import React, { useCallback, useEffect, useState } from 'react';
import { Save, ShieldCheck } from 'lucide-react';
import {
  ACTIVE_COMMERCE_CURRENCY_LIST,
  type StoreAdminView,
  type StoreStatus,
} from '@ferqora/sdk';
import { useAuth } from '../auth/AuthContext';
import { useToast } from '../../components/ToastContext';
import { extractApiError, type FormattedApiError } from '../../lib/sdk';
import { hasPermission } from '../../lib/permissions';
import { ErrorBanner, LoadingSkeleton, PageHeader, StatusBadge } from '../../components/ui';

export const StoreSettingsPage: React.FC = () => {
  const { client, user, ensureStepUp, refreshSession } = useAuth();
  const { pushToast } = useToast();
  const [store, setStore] = useState<StoreAdminView | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<FormattedApiError | null>(null);

  const [name, setName] = useState('');
  const [legalName, setLegalName] = useState('');
  const [currency, setCurrency] = useState('USD');
  const [locale, setLocale] = useState('en-US');
  const [timezone, setTimezone] = useState('UTC');
  const [taxInclusive, setTaxInclusive] = useState(false);
  const [status, setStatus] = useState('active');

  const canManage = hasPermission(user?.permissions, 'store.manage');

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const s = await client.adminGetStore();
      setStore(s);
      setName(s.name);
      setLegalName('');
      setCurrency(s.default_currency);
      setLocale(s.default_locale);
      setTimezone(s.timezone);
      setTaxInclusive(Boolean(s.tax_inclusive_pricing));
      setStatus(s.status);
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void load();
  }, [load]);

  const onSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const stepUpOk = await ensureStepUp('updating store settings');
    if (!stepUpOk) return;
    setSaving(true);
    try {
      const updated = await client.adminUpdateStore('true', {
        name: name.trim(),
        ...(legalName.trim() ? { legal_name: legalName.trim() } : {}),
        default_currency: currency,
        default_locale: locale.trim(),
        timezone: timezone.trim(),
        tax_inclusive_pricing: taxInclusive,
        status: status as StoreStatus,
      });
      setStore(updated);
      await refreshSession();
      pushToast('Store configuration saved.', 'success');
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="stack-lg">
      <PageHeader
        title="Store Settings"
        subtitle="Manage store identity, default currency, locale, timezone, and tax display policy."
        actions={store ? <StatusBadge status={store.status} /> : null}
      />

      <ErrorBanner error={error} onRetry={() => void load()} />

      {loading && !store ? (
        <LoadingSkeleton rows={5} />
      ) : store ? (
        <form className="card stack-md" onSubmit={onSave}>
          <div className="banner banner-info">
            <div className="row">
              <ShieldCheck size={16} aria-hidden="true" />
              <span>
                Store ID: <strong className="mono">{store.id}</strong> &bull; Slug:{' '}
                <strong className="mono">{store.slug}</strong>. Modifying store configuration
                requires <strong>store.manage</strong> permission and Step-Up MFA.
              </span>
            </div>
          </div>

          <div className="grid-2">
            <div className="field">
              <label className="field-label" htmlFor="store-name">
                Store Display Name
              </label>
              <input
                id="store-name"
                className="input"
                value={name}
                onChange={(e) => setName(e.target.value)}
                disabled={!canManage}
                required
              />
            </div>

            <div className="field">
              <label className="field-label" htmlFor="store-legal-name">
                Legal Entity Name
              </label>
              <input
                id="store-legal-name"
                className="input"
                value={legalName}
                onChange={(e) => setLegalName(e.target.value)}
                disabled={!canManage}
                placeholder="Optional registered company name"
              />
            </div>

            <div className="field">
              <label className="field-label" htmlFor="store-currency">
                Default Currency (ISO-4217)
              </label>
              <select
                id="store-currency"
                className="select"
                value={currency}
                onChange={(e) => setCurrency(e.target.value)}
                disabled={!canManage}
              >
                {ACTIVE_COMMERCE_CURRENCY_LIST.map((entry) => (
                  <option key={entry.code} value={entry.code}>
                    {entry.code} — {entry.name} ({entry.minor_units ?? 2} dp)
                  </option>
                ))}
              </select>
              <span className="field-hint">
                Active ISO 4217 commerce currencies ({ACTIVE_COMMERCE_CURRENCY_LIST.length}).
                Payment-provider currency support is validated independently by each provider adapter.
              </span>
            </div>

            <div className="field">
              <label className="field-label" htmlFor="store-locale">
                Default Locale (BCP-47)
              </label>
              <input
                id="store-locale"
                className="input mono"
                value={locale}
                onChange={(e) => setLocale(e.target.value)}
                disabled={!canManage}
                placeholder="en-US"
                required
              />
            </div>

            <div className="field">
              <label className="field-label" htmlFor="store-tz">
                IANA Timezone
              </label>
              <input
                id="store-tz"
                className="input mono"
                value={timezone}
                onChange={(e) => setTimezone(e.target.value)}
                disabled={!canManage}
                placeholder="UTC"
                required
              />
            </div>

            <div className="field">
              <label className="field-label" htmlFor="store-status">
                Store Operational Status
              </label>
              <select
                id="store-status"
                className="select"
                value={status}
                onChange={(e) => setStatus(e.target.value)}
                disabled={!canManage}
              >
                <option value="active">Active</option>
                <option value="paused">Paused</option>
              </select>
            </div>
          </div>

          <label className="row" style={{ cursor: canManage ? 'pointer' : 'default' }}>
            <input
              type="checkbox"
              checked={taxInclusive}
              onChange={(e) => setTaxInclusive(e.target.checked)}
              disabled={!canManage}
            />
            <span>Catalog prices are tax-inclusive (VAT / GST included in displayed prices)</span>
          </label>

          {canManage && (
            <div className="row" style={{ justifyContent: 'flex-end' }}>
              <button type="submit" className="btn btn-primary" disabled={saving}>
                <Save size={16} aria-hidden="true" />
                {saving ? 'Saving...' : 'Save Store Settings'}
              </button>
            </div>
          )}
        </form>
      ) : null}
    </div>
  );
};
