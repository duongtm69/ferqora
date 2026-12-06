import React, { useEffect, useState } from 'react';
import { FileDown, Lock, ShieldCheck } from 'lucide-react';
import type {
  DsarRequestType,
  StorefrontDsarIntakeResponse,
  StorefrontDsarStatusResponse,
} from '@ferqora/sdk';
import { useStorefront } from '../features/theme/ThemeContext';
import { useI18n } from '../features/i18n/I18nContext';
import { formatStorefrontError } from '../lib/sdk';
import { applySeoMetadata } from '../lib/seo';

const DSAR_TYPES: readonly DsarRequestType[] = [
  'access',
  'export',
  'rectification',
  'erasure',
  'restriction',
  'objection',
];

export default function PrivacyPage(): React.JSX.Element {
  const { client, theme } = useStorefront();
  const { locale, defaultLocale, enabledLocales, t } = useI18n();

  // Optional consent toggles MUST NEVER be pre-checked by default!
  const [marketingOptIn, setMarketingOptIn] = useState(false);
  const [analyticsOptIn, setAnalyticsOptIn] = useState(false);
  const [prefCustomerId, setPrefCustomerId] = useState('');
  const [prefEmail, setPrefEmail] = useState('');
  const [prefMessage, setPrefMessage] = useState<string | null>(null);
  const [prefError, setPrefError] = useState<string | null>(null);

  // DSAR submission
  const [requestType, setRequestType] = useState<DsarRequestType>('export');
  const [dsarEmail, setDsarEmail] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [intakeResult, setIntakeResult] = useState<StorefrontDsarIntakeResponse | null>(null);
  const [intakeError, setIntakeError] = useState<string | null>(null);

  // DSAR status check
  const [lookupId, setLookupId] = useState('');
  const [lookupEmail, setLookupEmail] = useState('');
  const [statusResult, setStatusResult] = useState<StorefrontDsarStatusResponse | null>(null);
  const [statusError, setStatusError] = useState<string | null>(null);

  useEffect(() => {
    applySeoMetadata({
      title: `${t('privacy.title')} — ${theme.brandName}`,
      description: t('privacy.intro', { brand: theme.brandName }),
      canonicalPath: '/privacy',
      locale,
      defaultLocale,
      enabledLocales,
    });
  }, [defaultLocale, enabledLocales, locale, t, theme.brandName]);

  const handleSubmitDsar = async (e: React.FormEvent) => {
    e.preventDefault();
    setIntakeError(null);
    setIntakeResult(null);
    if (!dsarEmail.trim()) return;
    setSubmitting(true);
    try {
      const res = await client.storefrontCreatePrivacyDsar({
        request_type: requestType,
        email: dsarEmail.trim(),
      });
      setIntakeResult(res);
      setLookupId(res.dsar_id);
      setLookupEmail(dsarEmail.trim());
    } catch (err) {
      setIntakeError(formatStorefrontError(err).message);
    } finally {
      setSubmitting(false);
    }
  };

  const handleLookupStatus = async (e: React.FormEvent) => {
    e.preventDefault();
    setStatusError(null);
    setStatusResult(null);
    if (!lookupId.trim() || !lookupEmail.trim()) return;
    try {
      const res = await client.storefrontGetPrivacyDsar(lookupId.trim(), lookupEmail.trim());
      setStatusResult(res);
    } catch (err) {
      setStatusError(formatStorefrontError(err).message);
    }
  };

  const handleSavePreferences = async (e: React.FormEvent) => {
    e.preventDefault();
    setPrefError(null);
    setPrefMessage(null);
    if (!prefCustomerId.trim() || !prefEmail.trim()) {
      setPrefError(t('privacy.missingFields'));
      return;
    }
    try {
      await client.storefrontUpdatePrivacyPreferences(prefCustomerId.trim(), prefEmail.trim(), {
        consent_type: 'marketing_email',
        granted: marketingOptIn,
        lawful_basis: 'consent',
        communication_class: 'optional_marketing',
      });
      const updated = await client.storefrontUpdatePrivacyPreferences(
        prefCustomerId.trim(),
        prefEmail.trim(),
        {
          consent_type: 'analytics_cookies',
          granted: analyticsOptIn,
          lawful_basis: 'consent',
          communication_class: 'analytics_cookies',
        }
      );
      setPrefMessage(
        t('privacy.savedStatus', {
          service: updated.required_service_comm_allowed ? t('privacy.enabled') : t('privacy.disabled'),
          marketing: updated.optional_marketing_allowed ? t('privacy.optedIn') : t('privacy.withdrawn'),
        })
      );
    } catch (err) {
      setPrefError(formatStorefrontError(err).message);
    }
  };

  return (
    <div style={{ display: 'grid', gap: 24, maxWidth: 820, margin: '0 auto' }} data-testid="storefront-privacy-page">
      <section className="sf-card">
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 8 }}>
          <ShieldCheck size={22} aria-hidden="true" />
          <h1 style={{ margin: 0, fontSize: '1.5rem' }}>{t('privacy.title')}</h1>
        </div>
        <p style={{ margin: 0, color: 'var(--sf-text-secondary)', lineHeight: 1.55 }}>
          {t('privacy.intro', { brand: theme.brandName })}
        </p>
      </section>

      {/* Communication Preferences (NEVER pre-checked!) */}
      <section className="sf-card" aria-label="Communication preferences">
        <h2 style={{ marginTop: 0, fontSize: '1.15rem' }}>{t('privacy.preferencesHeading')}</h2>
        <form onSubmit={handleSavePreferences} style={{ display: 'grid', gap: 12 }}>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 10 }}>
            <div>
              <label htmlFor="pref-customer-id" style={{ display: 'block', fontSize: 13, marginBottom: 4 }}>
                {t('privacy.customerId')}
              </label>
              <input
                id="pref-customer-id"
                className="sf-input"
                value={prefCustomerId}
                onChange={(e) => setPrefCustomerId(e.target.value)}
                placeholder="Customer UUID"
              />
            </div>
            <div>
              <label htmlFor="pref-customer-email" style={{ display: 'block', fontSize: 13, marginBottom: 4 }}>
                {t('privacy.customerEmail')}
              </label>
              <input
                id="pref-customer-email"
                type="email"
                className="sf-input"
                value={prefEmail}
                onChange={(e) => setPrefEmail(e.target.value)}
                placeholder="you@example.com"
              />
            </div>
          </div>

          <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <input
              type="checkbox"
              data-testid="marketing-opt-in-checkbox"
              checked={marketingOptIn}
              onChange={(e) => setMarketingOptIn(e.target.checked)}
            />
            <span>{t('privacy.marketingOptIn')}</span>
          </label>

          <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <input
              type="checkbox"
              data-testid="analytics-opt-in-checkbox"
              checked={analyticsOptIn}
              onChange={(e) => setAnalyticsOptIn(e.target.checked)}
            />
            <span>{t('privacy.analyticsOptIn')}</span>
          </label>

          {prefError ? (
            <div role="alert" style={{ color: '#b91c1c', fontSize: 14 }}>
              {prefError}
            </div>
          ) : null}
          {prefMessage ? (
            <div role="status" style={{ color: '#166534', fontSize: 14 }}>
              {prefMessage}
            </div>
          ) : null}

          <div>
            <button type="submit" className="sf-btn sf-btn-secondary">
              {t('privacy.savePreferences')}
            </button>
          </div>
        </form>
      </section>

      {/* Submit Privacy Request (DSAR) */}
      <section className="sf-card" aria-label="Submit a privacy request">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10 }}>
          <FileDown size={18} aria-hidden="true" />
          <h2 style={{ margin: 0, fontSize: '1.15rem' }}>Submit a Data Rights Request (DSAR)</h2>
        </div>
        <form onSubmit={handleSubmitDsar} style={{ display: 'grid', gap: 12 }}>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 10 }}>
            <div>
              <label htmlFor="sf-dsar-type" style={{ display: 'block', fontSize: 13, marginBottom: 4 }}>
                Request Type
              </label>
              <select
                id="sf-dsar-type"
                className="sf-input"
                value={requestType}
                onChange={(e) => setRequestType(e.target.value as DsarRequestType)}
              >
                {DSAR_TYPES.map((val) => (
                  <option key={val} value={val}>
                    {t(`privacy.dsar.${val}`)}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="sf-dsar-email" style={{ display: 'block', fontSize: 13, marginBottom: 4 }}>
                Email Address
              </label>
              <input
                id="sf-dsar-email"
                type="email"
                className="sf-input"
                required
                value={dsarEmail}
                onChange={(e) => setDsarEmail(e.target.value)}
                placeholder="you@example.com"
              />
            </div>
          </div>

          {intakeError ? (
            <div role="alert" style={{ color: '#b91c1c', fontSize: 14 }}>
              {intakeError}
            </div>
          ) : null}

          {intakeResult ? (
            <div
              role="status"
              data-testid="dsar-intake-confirmation"
              style={{
                padding: 12,
                borderRadius: 8,
                background: 'var(--sf-surface-muted, #f4f4f5)',
                fontSize: 14,
              }}
            >
              <strong>Request Reference:</strong> <code>{intakeResult.dsar_id}</code> ({intakeResult.status})
              <p style={{ margin: '6px 0 0' }}>{intakeResult.message}</p>
            </div>
          ) : null}

          <div>
            <button
              type="submit"
              className="sf-btn sf-btn-primary"
              disabled={submitting}
              data-testid="sf-submit-dsar-btn"
            >
              {submitting ? 'Submitting...' : 'Submit Privacy Request'}
            </button>
          </div>
        </form>
      </section>

      {/* Check DSAR Request Status */}
      <section className="sf-card" aria-label="Check privacy request status">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10 }}>
          <Lock size={18} aria-hidden="true" />
          <h2 style={{ margin: 0, fontSize: '1.15rem' }}>Check Request Status</h2>
        </div>
        <form onSubmit={handleLookupStatus} style={{ display: 'grid', gap: 12 }}>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 10 }}>
            <input
              aria-label="Request reference UUID"
              className="sf-input"
              value={lookupId}
              onChange={(e) => setLookupId(e.target.value)}
              placeholder="DSAR Request UUID"
              required
            />
            <input
              aria-label="Email used for request"
              type="email"
              className="sf-input"
              value={lookupEmail}
              onChange={(e) => setLookupEmail(e.target.value)}
              placeholder="you@example.com"
              required
            />
          </div>
          <div>
            <button type="submit" className="sf-btn sf-btn-secondary" data-testid="sf-check-dsar-btn">
              Check Status
            </button>
          </div>
        </form>

        {statusError ? (
          <div role="alert" style={{ color: '#b91c1c', fontSize: 14, marginTop: 10 }}>
            {statusError}
          </div>
        ) : null}

        {statusResult ? (
          <div style={{ marginTop: 12, fontSize: 14 }} data-testid="dsar-status-result">
            <div>
              <strong>Status:</strong> <code>{statusResult.status}</code> ·{' '}
              <strong>Verification:</strong> <code>{statusResult.verification_status}</code>
            </div>
            {statusResult.status === 'blocked_legal_hold' ? (
              <p style={{ color: '#b91c1c' }}>
                This request is currently paused due to an active legal or accounting retention hold.
              </p>
            ) : null}
            {statusResult.status === 'partially_completed' ? (
              <p style={{ color: '#92400e' }}>
                FERQORA records have been processed; external payment or tax providers require
                separate controller follow-up.
              </p>
            ) : null}
            {statusResult.resolution_summary ? (
              <p style={{ color: 'var(--sf-text-secondary)' }}>{statusResult.resolution_summary}</p>
            ) : null}
          </div>
        ) : null}
      </section>
    </div>
  );
}
