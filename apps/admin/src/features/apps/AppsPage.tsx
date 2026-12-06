import React, { useCallback, useEffect, useState } from 'react';
import { Copy, Plus, ShieldAlert } from 'lucide-react';
import type { InstalledApp } from '@ferqora/sdk';
import { useAuth } from '../auth/AuthContext';
import { useToast } from '../../components/ToastContext';
import { createIdempotencyKey, extractApiError, type FormattedApiError } from '../../lib/sdk';
import {
  Badge,
  ErrorBanner,
  LoadingSkeleton,
  Modal,
  PageHeader,
  ResponsiveTable,
  StatusBadge,
} from '../../components/ui';

const ALLOWED_APP_SCOPES = [
  'catalog.read',
  'catalog.write',
  'inventory.read',
  'inventory.write',
  'orders.read',
  'fulfillments.write',
  'customers.read',
  'webhooks.read',
  'webhooks.write',
] as const;

export const AppsPage: React.FC = () => {
  const { client, ensureStepUp } = useAuth();
  const { pushToast } = useToast();

  const [items, setItems] = useState<readonly InstalledApp[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<FormattedApiError | null>(null);

  const [installOpen, setInstallOpen] = useState(false);
  const [appIdentifier, setAppIdentifier] = useState('');
  const [name, setName] = useState('');
  const [version, setVersion] = useState('1.0.0');
  const [selectedScopes, setSelectedScopes] = useState<string[]>([
    'orders.read',
    'webhooks.read',
    'webhooks.write',
  ]);
  const [oneTimeReveal, setOneTimeReveal] = useState<InstalledApp | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await client.adminListInstalledApps({ limit: 50 });
      setItems(res.items);
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void load();
  }, [load]);

  const onInstall = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const ok = await ensureStepUp(`installing extension app "${name}"`);
    if (!ok) return;
    try {
      const installed = await client.adminInstallApp(createIdempotencyKey('app'), 'true', {
        app_identifier: appIdentifier.trim().toLowerCase(),
        name: name.trim(),
        version: version.trim(),
        sdk_constraint: '^1.0.0',
        permissions: selectedScopes,
        supported_events: ['order.placed.v1', 'payment.captured.v1', 'fulfillment.created.v1'],
      });
      setInstallOpen(false);
      setAppIdentifier('');
      setName('');
      setOneTimeReveal(installed);
      pushToast(`App "${installed.name}" installed.`, 'success');
      await load();
    } catch (err) {
      setError(extractApiError(err));
    }
  };

  const onSetStatus = async (app: InstalledApp, status: 'active' | 'disabled' | 'revoked') => {
    setError(null);
    const ok = await ensureStepUp(`setting app "${app.name}" to ${status}`);
    if (!ok) return;
    try {
      await client.adminUpdateAppStatus(app.id, status, 'true');
      pushToast(`App "${app.name}" is now ${status}.`, 'success');
      await load();
    } catch (err) {
      setError(extractApiError(err));
    }
  };

  return (
    <div className="stack-lg">
      <PageHeader
        title="Extension Apps"
        subtitle="Out-of-process declarative integrations with least-privilege scopes and Step-Up MFA lifecycle controls."
        actions={
          <button
            type="button"
            className="btn btn-primary btn-sm"
            onClick={() => setInstallOpen(true)}
          >
            <Plus size={14} aria-hidden="true" />
            Install App
          </button>
        }
      />

      <ErrorBanner error={error} onRetry={() => void load()} />

      <div className="card">
        {loading ? (
          <LoadingSkeleton rows={4} />
        ) : (
          <ResponsiveTable
            rows={items}
            rowKey={(a) => a.id}
            emptyTitle="No extension apps installed"
            emptyDescription="Install an out-of-process ERP, 3PL, or webhook integration app with explicit least-privilege scopes."
            columns={[
              {
                key: 'name',
                header: 'App',
                render: (a) => (
                  <div>
                    <strong>{a.name}</strong>
                    <div className="mono" style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                      {a.app_identifier} &bull; v{a.version}
                    </div>
                  </div>
                ),
              },
              {
                key: 'scopes',
                header: 'Authorized Scopes',
                render: (a) => (
                  <div className="row">
                    {a.permissions.map((s) => (
                      <Badge key={s} variant="neutral">
                        {s}
                      </Badge>
                    ))}
                  </div>
                ),
              },
              { key: 'status', header: 'Status', render: (a) => <StatusBadge status={a.status} /> },
              {
                key: 'act',
                header: 'Lifecycle',
                align: 'right',
                render: (a) => (
                  <div className="row" style={{ justifyContent: 'flex-end' }}>
                    {a.status === 'active' && (
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => void onSetStatus(a, 'disabled')}
                      >
                        Disable
                      </button>
                    )}
                    {a.status === 'disabled' && (
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        onClick={() => void onSetStatus(a, 'active')}
                      >
                        Re-enable
                      </button>
                    )}
                    {a.status !== 'revoked' && (
                      <button
                        type="button"
                        className="btn btn-danger btn-sm"
                        onClick={() => void onSetStatus(a, 'revoked')}
                      >
                        Revoke
                      </button>
                    )}
                  </div>
                ),
              },
            ]}
          />
        )}
      </div>

      <Modal open={installOpen} title="Install Extension App" onClose={() => setInstallOpen(false)}>
        <form className="stack-md" onSubmit={onInstall}>
          <div className="grid-2">
            <div className="field">
              <label className="field-label" htmlFor="app-name">
                App Name
              </label>
              <input
                id="app-name"
                className="input"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Acme 3PL Fulfillment"
                required
              />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="app-id">
                App Identifier
              </label>
              <input
                id="app-id"
                className="input mono"
                value={appIdentifier}
                onChange={(e) => setAppIdentifier(e.target.value)}
                placeholder="acme.fulfillment-3pl"
                required
              />
            </div>
          </div>
          <div className="field">
            <label className="field-label" htmlFor="app-ver">
              SemVer Version
            </label>
            <input
              id="app-ver"
              className="input mono"
              value={version}
              onChange={(e) => setVersion(e.target.value)}
              required
            />
          </div>
          <fieldset style={{ border: '1px solid var(--border-subtle)', borderRadius: 6, padding: 12 }}>
            <legend style={{ fontWeight: 600, fontSize: '0.82rem', padding: '0 6px' }}>
              Explicitly Authorized Scopes (Least Privilege)
            </legend>
            <div className="grid-2" style={{ gap: 8 }}>
              {ALLOWED_APP_SCOPES.map((sc) => (
                <label key={sc} className="row">
                  <input
                    type="checkbox"
                    checked={selectedScopes.includes(sc)}
                    onChange={(e) =>
                      setSelectedScopes((prev) =>
                        e.target.checked ? [...prev, sc] : prev.filter((x) => x !== sc)
                      )
                    }
                  />
                  <span className="mono" style={{ fontSize: '0.8rem' }}>
                    {sc}
                  </span>
                </label>
              ))}
            </div>
          </fieldset>
          <div className="row" style={{ justifyContent: 'flex-end' }}>
            <button type="button" className="btn btn-secondary" onClick={() => setInstallOpen(false)}>
              Cancel
            </button>
            <button
              type="submit"
              className="btn btn-primary"
              disabled={selectedScopes.length === 0}
            >
              Install App (Step-Up MFA)
            </button>
          </div>
        </form>
      </Modal>

      <Modal
        open={Boolean(oneTimeReveal)}
        title="One-Time App Credentials"
        onClose={() => setOneTimeReveal(null)}
      >
        {oneTimeReveal && (
          <div className="stack-md">
            <div className="banner banner-warning">
              <div className="row" style={{ alignItems: 'flex-start' }}>
                <ShieldAlert size={18} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
                <div>
                  Copy these credentials now. FERQORA stores only a SHA-256 hash of the API key and
                  an <code>FQMF2</code>-encrypted signing secret; these values will{' '}
                  <strong>never be displayed again</strong>.
                </div>
              </div>
            </div>
            {oneTimeReveal.api_key && (
              <div className="field">
                <span className="field-label">Scoped Integration API Key</span>
                <div className="row">
                  <code className="input mono" style={{ flex: 1 }}>
                    {oneTimeReveal.api_key}
                  </code>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => {
                      void navigator.clipboard?.writeText(oneTimeReveal.api_key ?? '');
                      pushToast('API key copied.', 'success');
                    }}
                  >
                    <Copy size={14} aria-hidden="true" />
                    Copy
                  </button>
                </div>
              </div>
            )}
            {oneTimeReveal.webhook_signing_secret && (
              <div className="field">
                <span className="field-label">Webhook Signing Secret</span>
                <code className="input mono">{oneTimeReveal.webhook_signing_secret}</code>
              </div>
            )}
            <div className="row" style={{ justifyContent: 'flex-end' }}>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => setOneTimeReveal(null)}
              >
                I Have Stored These Credentials
              </button>
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
};
