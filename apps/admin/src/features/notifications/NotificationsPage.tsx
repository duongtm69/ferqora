import React, { useCallback, useEffect, useState } from 'react';
import { Mail, RefreshCw, Save, Send, ShieldCheck } from 'lucide-react';
import type {
  AdminEmailConfigView,
  AdminEmailDeliveryView,
  EmailProviderKind,
  SmtpTlsMode,
} from '@ferqora/sdk';
import { useAuth } from '../auth/AuthContext';
import { useToast } from '../../components/ToastContext';
import { createIdempotencyKey, extractApiError, type FormattedApiError } from '../../lib/sdk';
import { hasPermission } from '../../lib/permissions';
import { formatDateTime } from '../../lib/money';
import {
  Badge,
  ErrorBanner,
  LoadingSkeleton,
  PageHeader,
  ResponsiveTable,
  StatusBadge,
} from '../../components/ui';

export const NotificationsPage: React.FC = () => {
  const { client, user, ensureStepUp } = useAuth();
  const { pushToast } = useToast();
  const canManage = hasPermission(user?.permissions, 'store.manage');

  const [config, setConfig] = useState<AdminEmailConfigView | null>(null);
  const [deliveries, setDeliveries] = useState<readonly AdminEmailDeliveryView[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [sendingTest, setSendingTest] = useState(false);
  const [error, setError] = useState<FormattedApiError | null>(null);

  const [providerKind, setProviderKind] = useState<EmailProviderKind>('disabled');
  const [enabled, setEnabled] = useState(false);
  const [fromName, setFromName] = useState('');
  const [fromEmail, setFromEmail] = useState('');
  const [replyToEmail, setReplyToEmail] = useState('');
  const [smtpHost, setSmtpHost] = useState('');
  const [smtpPort, setSmtpPort] = useState('587');
  const [smtpTlsMode, setSmtpTlsMode] = useState<SmtpTlsMode>('starttls');
  const [smtpUsername, setSmtpUsername] = useState('');
  const [credential, setCredential] = useState('');
  const [apiEndpointUrl, setApiEndpointUrl] = useState('');
  const [notifyOrderConfirmed, setNotifyOrderConfirmed] = useState(true);
  const [notifyFulfillmentShipped, setNotifyFulfillmentShipped] = useState(true);
  const [notifyRefundSucceeded, setNotifyRefundSucceeded] = useState(true);

  const [testRecipient, setTestRecipient] = useState('');
  const [testLocale, setTestLocale] = useState('en-US');

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [cfg, delRes] = await Promise.all([
        client.adminGetEmailNotificationConfig(),
        client.adminListEmailDeliveries({ limit: 50 }),
      ]);
      setConfig(cfg);
      setDeliveries(delRes.items);
      setProviderKind(cfg.provider_kind);
      setEnabled(cfg.enabled);
      setFromName(cfg.from_name);
      setFromEmail(cfg.from_email);
      setReplyToEmail(cfg.reply_to_email ?? '');
      setSmtpHost(cfg.smtp_host ?? '');
      setSmtpPort(cfg.smtp_port ? String(cfg.smtp_port) : '587');
      setSmtpTlsMode(cfg.smtp_tls_mode);
      setSmtpUsername(cfg.smtp_username ?? '');
      setCredential('');
      setApiEndpointUrl(cfg.api_endpoint_url ?? '');
      setNotifyOrderConfirmed(cfg.notify_order_confirmed);
      setNotifyFulfillmentShipped(cfg.notify_fulfillment_shipped);
      setNotifyRefundSucceeded(cfg.notify_refund_succeeded);
      if (user?.email) {
        setTestRecipient((prev) => prev || user.email);
      }
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  }, [client, user?.email]);

  useEffect(() => {
    void load();
  }, [load]);

  const onSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const stepUpOk = await ensureStepUp('updating transactional email settings');
    if (!stepUpOk) return;
    setSaving(true);
    try {
      const parsedPort = smtpPort.trim() ? Number.parseInt(smtpPort.trim(), 10) : null;
      const updated = await client.adminUpsertEmailNotificationConfig('true', {
        provider_kind: providerKind,
        enabled,
        from_name: fromName.trim(),
        from_email: fromEmail.trim(),
        reply_to_email: replyToEmail.trim() || null,
        smtp_host: smtpHost.trim() || null,
        smtp_port: Number.isFinite(parsedPort) ? parsedPort : null,
        smtp_tls_mode: smtpTlsMode,
        smtp_username: smtpUsername.trim() || null,
        credential: credential.trim() || null,
        api_endpoint_url: apiEndpointUrl.trim() || null,
        notify_order_confirmed: notifyOrderConfirmed,
        notify_fulfillment_shipped: notifyFulfillmentShipped,
        notify_refund_succeeded: notifyRefundSucceeded,
      });
      setConfig(updated);
      setCredential('');
      pushToast('Transactional email configuration encrypted and saved.', 'success');
      await load();
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setSaving(false);
    }
  };

  const onSendTest = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!testRecipient.trim()) return;
    setError(null);
    const stepUpOk = await ensureStepUp('sending a test transactional email');
    if (!stepUpOk) return;
    setSendingTest(true);
    try {
      const queued = await client.adminSendTestEmailNotification(
        createIdempotencyKey('email-test'),
        'true',
        {
          recipient_email: testRecipient.trim(),
          locale: testLocale,
        }
      );
      pushToast(`Test email queued (${queued.id.slice(0, 8)}).`, 'success');
      await load();
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setSendingTest(false);
    }
  };

  return (
    <div className="stack-lg">
      <PageHeader
        title="Transactional Email Notifications"
        subtitle="Configure encrypted SMTP or Resend HTTPS dispatch for order confirmations, shipments, and refunds."
        actions={
          <div className="row">
            {config && (
              <Badge variant={config.enabled ? 'success' : 'neutral'}>
                {config.enabled ? `${config.provider_kind} active` : 'Disabled'}
              </Badge>
            )}
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => void load()}>
              <RefreshCw size={14} aria-hidden="true" />
              Refresh
            </button>
          </div>
        }
      />

      <ErrorBanner error={error} onRetry={() => void load()} />

      {loading && !config ? (
        <LoadingSkeleton rows={5} />
      ) : (
        <>
          <form className="card stack-md" onSubmit={onSave}>
            <div className="banner banner-info">
              <div className="row">
                <ShieldCheck size={16} aria-hidden="true" />
                <span>
                  Provider credentials are sealed with store-scoped <strong className="mono">FQMF2</strong>{' '}
                  AEAD encryption. Recipient addresses are encrypted only while queued and scrubbed
                  upon terminal delivery.
                </span>
              </div>
            </div>

            <div className="grid-2">
              <div className="field">
                <label className="field-label" htmlFor="email-provider-kind">
                  Provider Adapter
                </label>
                <select
                  id="email-provider-kind"
                  className="select"
                  value={providerKind}
                  onChange={(e) => setProviderKind(e.target.value as EmailProviderKind)}
                  disabled={!canManage}
                >
                  <option value="disabled">Disabled</option>
                  <option value="console_sink">Console Sink (Structured Log Only)</option>
                  <option value="smtp">SMTP (STARTTLS / Implicit TLS)</option>
                  <option value="resend_https">Resend HTTPS API</option>
                </select>
              </div>

              <div className="field" style={{ justifyContent: 'flex-end' }}>
                <label className="row" style={{ cursor: canManage ? 'pointer' : 'default', marginTop: 22 }}>
                  <input
                    type="checkbox"
                    checked={enabled}
                    onChange={(e) => setEnabled(e.target.checked)}
                    disabled={!canManage}
                  />
                  <span>Enable transactional email delivery</span>
                </label>
              </div>

              <div className="field">
                <label className="field-label" htmlFor="email-from-name">
                  Sender Name
                </label>
                <input
                  id="email-from-name"
                  className="input"
                  value={fromName}
                  onChange={(e) => setFromName(e.target.value)}
                  disabled={!canManage}
                  required
                />
              </div>

              <div className="field">
                <label className="field-label" htmlFor="email-from-addr">
                  Sender Email Address
                </label>
                <input
                  id="email-from-addr"
                  type="email"
                  className="input"
                  value={fromEmail}
                  onChange={(e) => setFromEmail(e.target.value)}
                  disabled={!canManage}
                  required
                />
              </div>

              <div className="field">
                <label className="field-label" htmlFor="email-reply-to">
                  Reply-To Email (Optional)
                </label>
                <input
                  id="email-reply-to"
                  type="email"
                  className="input"
                  value={replyToEmail}
                  onChange={(e) => setReplyToEmail(e.target.value)}
                  disabled={!canManage}
                  placeholder="support@example.com"
                />
              </div>

              <div className="field">
                <label className="field-label" htmlFor="email-credential">
                  Provider Credential {config?.has_credential ? `(Saved: ${config.credential_hint ?? '********'})` : ''}
                </label>
                <input
                  id="email-credential"
                  type="password"
                  className="input"
                  value={credential}
                  onChange={(e) => setCredential(e.target.value)}
                  disabled={!canManage}
                  placeholder={config?.has_credential ? 'Leave blank to keep saved credential' : 'SMTP password or Resend API key'}
                />
              </div>
            </div>

            {providerKind === 'smtp' && (
              <div className="grid-2">
                <div className="field">
                  <label className="field-label" htmlFor="smtp-host">
                    SMTP Host
                  </label>
                  <input
                    id="smtp-host"
                    className="input"
                    value={smtpHost}
                    onChange={(e) => setSmtpHost(e.target.value)}
                    disabled={!canManage}
                    placeholder="smtp.mailserver.example"
                  />
                </div>
                <div className="field">
                  <label className="field-label" htmlFor="smtp-port">
                    SMTP Port
                  </label>
                  <input
                    id="smtp-port"
                    type="number"
                    className="input"
                    value={smtpPort}
                    onChange={(e) => setSmtpPort(e.target.value)}
                    disabled={!canManage}
                    min={1}
                    max={65535}
                  />
                </div>
                <div className="field">
                  <label className="field-label" htmlFor="smtp-tls-mode">
                    SMTP TLS Mode
                  </label>
                  <select
                    id="smtp-tls-mode"
                    className="select"
                    value={smtpTlsMode}
                    onChange={(e) => setSmtpTlsMode(e.target.value as SmtpTlsMode)}
                    disabled={!canManage}
                  >
                    <option value="starttls">STARTTLS (Recommended)</option>
                    <option value="implicit_tls">Implicit TLS (Port 465)</option>
                    <option value="none_local_test">Plaintext Local Test Only</option>
                  </select>
                </div>
                <div className="field">
                  <label className="field-label" htmlFor="smtp-username">
                    SMTP Username
                  </label>
                  <input
                    id="smtp-username"
                    className="input"
                    value={smtpUsername}
                    onChange={(e) => setSmtpUsername(e.target.value)}
                    disabled={!canManage}
                  />
                </div>
              </div>
            )}

            {providerKind === 'resend_https' && (
              <div className="field">
                <label className="field-label" htmlFor="resend-endpoint">
                  API Endpoint URL (Optional Override)
                </label>
                <input
                  id="resend-endpoint"
                  className="input"
                  value={apiEndpointUrl}
                  onChange={(e) => setApiEndpointUrl(e.target.value)}
                  disabled={!canManage}
                  placeholder="https://api.resend.com/emails"
                />
              </div>
            )}

            <div className="row" style={{ gap: 20, flexWrap: 'wrap' }}>
              <label className="row" style={{ cursor: canManage ? 'pointer' : 'default' }}>
                <input
                  type="checkbox"
                  checked={notifyOrderConfirmed}
                  onChange={(e) => setNotifyOrderConfirmed(e.target.checked)}
                  disabled={!canManage}
                />
                <span>Order confirmed notifications</span>
              </label>
              <label className="row" style={{ cursor: canManage ? 'pointer' : 'default' }}>
                <input
                  type="checkbox"
                  checked={notifyFulfillmentShipped}
                  onChange={(e) => setNotifyFulfillmentShipped(e.target.checked)}
                  disabled={!canManage}
                />
                <span>Shipment notifications</span>
              </label>
              <label className="row" style={{ cursor: canManage ? 'pointer' : 'default' }}>
                <input
                  type="checkbox"
                  checked={notifyRefundSucceeded}
                  onChange={(e) => setNotifyRefundSucceeded(e.target.checked)}
                  disabled={!canManage}
                />
                <span>Refund confirmation notifications</span>
              </label>
            </div>

            {canManage && (
              <div>
                <button type="submit" className="btn btn-primary" disabled={saving}>
                  <Save size={15} aria-hidden="true" />
                  {saving ? 'Saving...' : 'Save Email Settings'}
                </button>
              </div>
            )}
          </form>

          {canManage && (
            <form className="card stack-md" onSubmit={onSendTest}>
              <div className="card-header">
                <h2 className="card-title">
                  <Mail size={16} aria-hidden="true" style={{ marginRight: 6, verticalAlign: 'text-bottom' }} />
                  Send Verification Test Email
                </h2>
                {config?.last_tested_at && (
                  <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                    Last tested: {formatDateTime(config.last_tested_at)}
                  </span>
                )}
              </div>
              <div className="row" style={{ alignItems: 'flex-end', flexWrap: 'wrap' }}>
                <div className="field" style={{ flex: '1 1 260px' }}>
                  <label className="field-label" htmlFor="test-email-recipient">
                    Recipient Email
                  </label>
                  <input
                    id="test-email-recipient"
                    type="email"
                    className="input"
                    value={testRecipient}
                    onChange={(e) => setTestRecipient(e.target.value)}
                    placeholder="merchant@example.com"
                    required
                  />
                </div>
                <div className="field" style={{ minWidth: 160 }}>
                  <label className="field-label" htmlFor="test-email-locale">
                    Template Locale
                  </label>
                  <select
                    id="test-email-locale"
                    className="select"
                    value={testLocale}
                    onChange={(e) => setTestLocale(e.target.value)}
                  >
                    <option value="en-US">English (en-US)</option>
                    <option value="vi-VN">Tieng Viet (vi-VN)</option>
                  </select>
                </div>
                <button type="submit" className="btn btn-secondary" disabled={sendingTest || !config?.enabled}>
                  <Send size={14} aria-hidden="true" />
                  {sendingTest ? 'Queueing...' : 'Send Test Email'}
                </button>
              </div>
            </form>
          )}

          <section className="card stack-sm" aria-label="Transactional email delivery log">
            <div className="card-header">
              <h2 className="card-title">Recent Delivery Audit Queue (Redacted)</h2>
              <Badge variant="neutral">{deliveries.length} records</Badge>
            </div>
            <ResponsiveTable
              rows={deliveries}
              rowKey={(d) => d.id}
              emptyTitle="No email deliveries recorded yet"
              emptyDescription="Queued test emails and order lifecycle notifications appear here without storing plaintext recipient PII."
              columns={[
                {
                  key: 'template',
                  header: 'Template',
                  render: (d) => <span className="mono">{d.template_key} ({d.locale})</span>,
                },
                {
                  key: 'subject',
                  header: 'Subject',
                  render: (d) => <span>{d.subject}</span>,
                },
                {
                  key: 'hash',
                  header: 'Recipient Hash',
                  render: (d) => <span className="mono">{d.recipient_email_sha256.slice(0, 12)}...</span>,
                },
                {
                  key: 'status',
                  header: 'Status',
                  render: (d) => <StatusBadge status={d.status} />,
                },
                {
                  key: 'attempts',
                  header: 'Attempts',
                  align: 'right',
                  render: (d) => <span className="num">{d.attempts}/{d.max_attempts}</span>,
                },
                {
                  key: 'created',
                  header: 'Queued At',
                  render: (d) => <span className="num">{formatDateTime(d.created_at)}</span>,
                },
              ]}
            />
          </section>
        </>
      )}
    </div>
  );
};
