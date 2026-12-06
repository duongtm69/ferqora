import React, { useCallback, useEffect, useState } from 'react';
import { KeyRound, Plus, RefreshCw, RotateCcw, ShieldAlert } from 'lucide-react';
import type { InstalledApp, WebhookDeliverySummary, WebhookSubscription } from '@ferqora/sdk';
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

const SUPPORTED_EVENTS = [
  'order.placed.v1',
  'order.cancelled.v1',
  'payment.captured.v1',
  'refund.succeeded.v1',
  'fulfillment.created.v1',
  'product.published.v1',
] as const;

export const WebhooksPage: React.FC = () => {
  const { client, ensureStepUp } = useAuth();
  const { pushToast } = useToast();

  const [subs, setSubs] = useState<readonly WebhookSubscription[]>([]);
  const [deliveries, setDeliveries] = useState<readonly WebhookDeliverySummary[]>([]);
  const [apps, setApps] = useState<readonly InstalledApp[]>([]);
  const [tab, setTab] = useState<'subscriptions' | 'deliveries'>('subscriptions');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<FormattedApiError | null>(null);

  const [createOpen, setCreateOpen] = useState(false);
  const [appId, setAppId] = useState('');
  const [eventType, setEventType] = useState<string>('order.placed.v1');
  const [targetUrl, setTargetUrl] = useState('');
  const [description, setDescription] = useState('');
  const [oneTimeSecret, setOneTimeSecret] = useState<{ label: string; secret: string } | null>(
    null
  );

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [sRes, dRes] = await Promise.all([
        client.adminListWebhookSubscriptions({ limit: 50 }),
        client.adminListWebhookDeliveries({ limit: 50 }),
      ]);
      setSubs(sRes.items);
      setDeliveries(dRes.items);
      try {
        const aRes = await client.adminListInstalledApps({ limit: 50 });
        const activeApps = aRes.items.filter((a) => a.status === 'active');
        setApps(activeApps);
        if (activeApps[0]) setAppId((prev) => prev || activeApps[0].id);
      } catch {
        // Optional if staff lacks apps.manage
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

  const onCreateSub = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!appId) return;
    setError(null);
    try {
      const created = await client.adminCreateWebhookSubscription(createIdempotencyKey('wh'), {
        installed_app_id: appId,
        event_type: eventType,
        target_url: targetUrl.trim(),
        description: description.trim() || null,
      });
      setCreateOpen(false);
      setTargetUrl('');
      setDescription('');
      if (created.signing_secret) {
        setOneTimeSecret({
          label: `Webhook Subscription (${created.event_type})`,
          secret: created.signing_secret,
        });
      }
      pushToast('HTTPS webhook subscription registered.', 'success');
      await load();
    } catch (err) {
      setError(extractApiError(err));
    }
  };

  const onRotate = async (sub: WebhookSubscription) => {
    setError(null);
    const ok = await ensureStepUp(`rotating signing secret for ${sub.event_type}`);
    if (!ok) return;
    try {
      const res = await client.adminRotateWebhookSecret(sub.id, 'true', 24);
      setOneTimeSecret({
        label: `Rotated Secret (24h dual-signature grace window)`,
        secret: res.signing_secret,
      });
      pushToast('Webhook signing secret rotated with 24h grace window.', 'success');
      await load();
    } catch (err) {
      setError(extractApiError(err));
    }
  };

  const onRedrive = async (d: WebhookDeliverySummary) => {
    setError(null);
    try {
      await client.adminRedriveWebhookDelivery(d.id);
      pushToast(`Delivery ${d.id.slice(0, 8)} requeued for redrive.`, 'success');
      await load();
    } catch (err) {
      setError(extractApiError(err));
    }
  };

  return (
    <div className="stack-lg">
      <PageHeader
        title="Outbound Webhooks & Delivery Queue"
        subtitle="SSRF-protected, DNS-pinned HTTPS delivery with dual-secret HMAC-SHA256 signing, exponential backoff, and DLQ redrive."
        actions={
          <div className="row">
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => void load()}>
              <RefreshCw size={14} aria-hidden="true" />
              Refresh
            </button>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => setCreateOpen(true)}
              disabled={apps.length === 0}
            >
              <Plus size={14} aria-hidden="true" />
              Register Endpoint
            </button>
          </div>
        }
      />

      <div className="tabs" role="tablist">
        <button
          type="button"
          role="tab"
          className="tab-btn"
          aria-selected={tab === 'subscriptions'}
          onClick={() => setTab('subscriptions')}
        >
          Subscriptions ({subs.length})
        </button>
        <button
          type="button"
          role="tab"
          className="tab-btn"
          aria-selected={tab === 'deliveries'}
          onClick={() => setTab('deliveries')}
        >
          Deliveries &amp; DLQ ({deliveries.length})
        </button>
      </div>

      <ErrorBanner error={error} onRetry={() => void load()} />

      <div className="card">
        {loading ? (
          <LoadingSkeleton rows={4} />
        ) : tab === 'subscriptions' ? (
          <ResponsiveTable
            rows={subs}
            rowKey={(s) => s.id}
            emptyTitle="No webhook subscriptions"
            emptyDescription="Install an active extension app first, then register HTTPS webhook endpoints."
            columns={[
              {
                key: 'event',
                header: 'Event & Endpoint',
                render: (s) => (
                  <div>
                    <Badge variant="neutral">{s.event_type}</Badge>
                    <div className="mono" style={{ fontSize: '0.78rem', marginTop: 4 }}>
                      {s.target_url}
                    </div>
                  </div>
                ),
              },
              {
                key: 'kv',
                header: 'Key Ver',
                render: (s) => <span className="mono">kv={s.secret_key_version}</span>,
              },
              {
                key: 'status',
                header: 'Status',
                render: (s) => <StatusBadge status={s.active ? 'active' : 'disabled'} />,
              },
              {
                key: 'act',
                header: 'Secret',
                align: 'right',
                render: (s) => (
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => void onRotate(s)}
                  >
                    <KeyRound size={14} aria-hidden="true" />
                    Rotate Secret
                  </button>
                ),
              },
            ]}
          />
        ) : (
          <ResponsiveTable
            rows={deliveries}
            rowKey={(d) => d.id}
            emptyTitle="No outbound webhook deliveries yet"
            emptyDescription="Committed commerce events fan out to active subscriptions and appear here with full attempt telemetry."
            columns={[
              {
                key: 'ev',
                header: 'Event',
                render: (d) => (
                  <div>
                    <span className="mono" style={{ fontWeight: 600 }}>
                      {d.event_type}
                    </span>
                    <div className="mono" style={{ fontSize: '0.74rem', color: 'var(--text-secondary)' }}>
                      {d.target_url}
                    </div>
                  </div>
                ),
              },
              { key: 'status', header: 'Status', render: (d) => <StatusBadge status={d.status} /> },
              {
                key: 'att',
                header: 'Attempts / HTTP',
                render: (d) => (
                  <span className="num">
                    {d.attempt_count}/{d.max_attempts} (HTTP {d.last_http_status ?? '—'})
                  </span>
                ),
              },
              {
                key: 'time',
                header: 'Next Retry / Created',
                render: (d) => (
                  <span className="num">
                    {d.next_retry_at ? formatDateTime(d.next_retry_at) : formatDateTime(d.created_at)}
                  </span>
                ),
              },
              {
                key: 'act',
                header: 'Action',
                align: 'right',
                render: (d) =>
                  ['dead_lettered', 'failed'].includes(d.status) ? (
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      onClick={() => void onRedrive(d)}
                    >
                      <RotateCcw size={14} aria-hidden="true" />
                      Redrive
                    </button>
                  ) : (
                    <span className="field-hint">—</span>
                  ),
              },
            ]}
          />
        )}
      </div>

      <Modal open={createOpen} title="Register HTTPS Webhook Endpoint" onClose={() => setCreateOpen(false)}>
        <form className="stack-md" onSubmit={onCreateSub}>
          <div className="field">
            <label className="field-label" htmlFor="wh-app">
              Owning Extension App
            </label>
            <select
              id="wh-app"
              className="select"
              value={appId}
              onChange={(e) => setAppId(e.target.value)}
              required
            >
              {apps.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name} ({a.app_identifier})
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label className="field-label" htmlFor="wh-event">
              Event Type
            </label>
            <select
              id="wh-event"
              className="select mono"
              value={eventType}
              onChange={(e) => setEventType(e.target.value)}
            >
              {SUPPORTED_EVENTS.map((ev) => (
                <option key={ev} value={ev}>
                  {ev}
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label className="field-label" htmlFor="wh-url">
              Public HTTPS Target URL (Port 443 only)
            </label>
            <input
              id="wh-url"
              className="input mono"
              placeholder="https://hooks.partner.example.com/ferqora"
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              required
            />
          </div>
          <div className="field">
            <label className="field-label" htmlFor="wh-desc">
              Description
            </label>
            <input
              id="wh-desc"
              className="input"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="ERP order ingestion"
            />
          </div>
          <div className="row" style={{ justifyContent: 'flex-end' }}>
            <button type="button" className="btn btn-secondary" onClick={() => setCreateOpen(false)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary">
              Register Endpoint
            </button>
          </div>
        </form>
      </Modal>

      <Modal
        open={Boolean(oneTimeSecret)}
        title="One-Time Webhook Signing Secret"
        onClose={() => setOneTimeSecret(null)}
      >
        {oneTimeSecret && (
          <div className="stack-md">
            <div className="banner banner-warning">
              <div className="row" style={{ alignItems: 'flex-start' }}>
                <ShieldAlert size={18} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
                <div>
                  Store this HMAC-SHA256 signing secret safely now. It is encrypted with{' '}
                  <code>FQMF2</code> at rest and will not be revealed again.
                </div>
              </div>
            </div>
            <div className="field">
              <span className="field-label">{oneTimeSecret.label}</span>
              <code className="input mono">{oneTimeSecret.secret}</code>
            </div>
            <div className="row" style={{ justifyContent: 'flex-end' }}>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => setOneTimeSecret(null)}
              >
                Done
              </button>
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
};
