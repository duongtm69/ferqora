import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  FileDown,
  Globe2,
  Languages,
  PackageCheck,
  RefreshCw,
  Send,
} from 'lucide-react';
import type {
  AdminCatalogTranslationsResponse,
  CatalogTranslationRecord,
  Product,
  StoreLocalizationSettings,
  TranslationEntityType,
  TranslationStatus,
} from '@ferqora/sdk';
import { useAuth } from '../auth/AuthContext';
import { useToast } from '../../components/ToastContext';
import { Badge, LoadingSkeleton, PageHeader } from '../../components/ui';

const ENTITY_TYPES: readonly TranslationEntityType[] = [
  'product',
  'variant',
  'category',
  'collection',
  'page',
  'shipping_method',
];

const SUGGESTED_TIMEZONES: readonly string[] = [
  'UTC',
  'America/New_York',
  'America/Chicago',
  'America/Los_Angeles',
  'Europe/London',
  'Europe/Berlin',
  'Asia/Ho_Chi_Minh',
  'Asia/Tokyo',
  'Asia/Riyadh',
  'Australia/Sydney',
];

function badgeForTranslationStatus(status: TranslationStatus): 'success' | 'warning' | 'danger' | 'neutral' {
  if (status === 'published') return 'success';
  if (status === 'approved') return 'warning';
  if (status === 'needs_review') return 'danger';
  return 'neutral';
}

function previewTimestampInTz(tz: string, locale: string): string {
  try {
    return new Intl.DateTimeFormat(locale || 'en-US', {
      dateStyle: 'medium',
      timeStyle: 'long',
      timeZone: tz,
    }).format(new Date('2026-07-15T12:00:00Z'));
  } catch {
    return 'Invalid IANA timezone';
  }
}

export const LocalizationPage: React.FC = () => {
  const { client, ensureStepUp } = useAuth();
  const { pushToast } = useToast();

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [settings, setSettings] = useState<StoreLocalizationSettings | null>(null);
  const [translations, setTranslations] = useState<AdminCatalogTranslationsResponse | null>(null);
  const [products, setProducts] = useState<readonly Product[]>([]);

  // Store localization settings form
  const [defaultLocale, setDefaultLocale] = useState('en-US');
  const [fallbackLocale, setFallbackLocale] = useState('en-US');
  const [enabledLocalesCsv, setEnabledLocalesCsv] = useState('en-US, vi-VN, ja-JP, ar-SA');
  const [switcherEnabled, setSwitcherEnabled] = useState(true);
  const [storeTimezone, setStoreTimezone] = useState('UTC');
  const [savingSettings, setSavingSettings] = useState(false);

  // Translation editor form
  const [entityType, setEntityType] = useState<TranslationEntityType>('product');
  const [entityId, setEntityId] = useState('');
  const [localeCode, setLocaleCode] = useState('vi-VN');
  const [title, setTitle] = useState('');
  const [slug, setSlug] = useState('');
  const [seoTitle, setSeoTitle] = useState('');
  const [seoDescription, setSeoDescription] = useState('');
  const [status, setStatus] = useState<TranslationStatus>('draft');
  const [isMachineGenerated, setIsMachineGenerated] = useState(false);
  const [savingTranslation, setSavingTranslation] = useState(false);

  // Variant customs metadata form
  const [customsVariantId, setCustomsVariantId] = useState('');
  const [originCountry, setOriginCountry] = useState('VN');
  const [customsDesc, setCustomsDesc] = useState('');
  const [hsCode, setHsCode] = useState('');
  const [declaredMinor, setDeclaredMinor] = useState('2500');
  const [declaredCurrency, setDeclaredCurrency] = useState('USD');
  const [savingCustoms, setSavingCustoms] = useState(false);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [locSettings, trRes, prodRes] = await Promise.all([
        client.adminGetLocalizationSettings(),
        client.adminListCatalogTranslations(),
        typeof client.adminListProducts === 'function'
          ? client.adminListProducts({ limit: 25 }).catch(() => ({ items: [] as Product[], next_cursor: null }))
          : Promise.resolve({ items: [] as Product[], next_cursor: null }),
      ]);
      setSettings(locSettings);
      setDefaultLocale(locSettings.default_locale);
      setFallbackLocale(locSettings.fallback_locale);
      setEnabledLocalesCsv(locSettings.enabled_locales.join(', '));
      setSwitcherEnabled(locSettings.show_language_switcher);
      setStoreTimezone(locSettings.default_timezone);
      setTranslations(trRes);
      setProducts(prodRes.items ?? []);
      const firstProd = prodRes.items?.[0];
      if (firstProd) {
        setEntityId((prev) => prev || firstProd.id);
        const firstVar = firstProd.variants?.[0];
        if (firstVar) {
          setCustomsVariantId((prev) => prev || firstVar.id);
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load localization settings');
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingSettings(true);
    try {
      const ok = await ensureStepUp('Update store localization & timezone settings');
      if (!ok) return;
      const enabledLocales = enabledLocalesCsv
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const updated = await client.adminUpsertLocalizationSettings(
        {
          default_locale: defaultLocale.trim(),
          fallback_locale: fallbackLocale.trim(),
          enabled_locales: enabledLocales,
          show_language_switcher: switcherEnabled,
          default_timezone: storeTimezone.trim(),
        },
        'true'
      );
      setSettings(updated);
      pushToast('Store localization settings saved.', 'success');
    } catch (err) {
      pushToast(err instanceof Error ? err.message : 'Failed to save settings', 'danger');
    } finally {
      setSavingSettings(false);
    }
  };

  const handleUpsertTranslation = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!entityId.trim() || !localeCode.trim()) {
      pushToast('Canonical entity ID and BCP 47 locale code are required.', 'danger');
      return;
    }
    setSavingTranslation(true);
    try {
      const ok = await ensureStepUp('Save catalog translation');
      if (!ok) return;
      await client.adminUpsertCatalogTranslation(
        {
          entity_type: entityType,
          entity_id: entityId.trim(),
          locale_code: localeCode.trim(),
          title: title.trim() || null,
          slug: slug.trim() || null,
          seo_title: seoTitle.trim() || null,
          seo_description: seoDescription.trim() || null,
          status,
          is_machine_generated: isMachineGenerated,
        },
        'true'
      );
      pushToast(`Saved ${localeCode} translation (${status}).`, 'success');
      await loadAll();
    } catch (err) {
      pushToast(err instanceof Error ? err.message : 'Failed to save translation', 'danger');
    } finally {
      setSavingTranslation(false);
    }
  };

  const handleApprove = async (tr: CatalogTranslationRecord) => {
    try {
      const ok = await ensureStepUp('Approve catalog translation');
      if (!ok) return;
      await client.adminApproveCatalogTranslation(tr.id, 'true');
      pushToast(`Approved ${tr.locale_code} translation.`, 'success');
      await loadAll();
    } catch (err) {
      pushToast(err instanceof Error ? err.message : 'Approval failed', 'danger');
    }
  };

  const handlePublish = async (tr: CatalogTranslationRecord) => {
    try {
      const ok = await ensureStepUp('Publish catalog translation');
      if (!ok) return;
      await client.adminPublishCatalogTranslation(tr.id, 'true');
      pushToast(`Published ${tr.locale_code} translation to storefront & sitemap.`, 'success');
      await loadAll();
    } catch (err) {
      pushToast(err instanceof Error ? err.message : 'Publish failed', 'danger');
    }
  };

  const handleExport = async () => {
    try {
      const bundle = await client.adminExportCatalogTranslations();
      pushToast(`Exported ${bundle.count} catalog translation records.`, 'success');
    } catch (err) {
      pushToast(err instanceof Error ? err.message : 'Export failed', 'danger');
    }
  };

  const handleSaveCustoms = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!customsVariantId.trim()) {
      pushToast('Select or enter a variant UUID first.', 'danger');
      return;
    }
    setSavingCustoms(true);
    try {
      const ok = await ensureStepUp('Update variant customs metadata');
      if (!ok) return;
      const minorNum = declaredMinor.trim() ? Number.parseInt(declaredMinor.trim(), 10) : null;
      await client.adminUpsertVariantCustomsMetadata(
        customsVariantId.trim(),
        {
          country_of_origin: originCountry.trim() || null,
          customs_description: customsDesc.trim() || null,
          hs_tariff_code: hsCode.trim() || null,
          declared_value_minor: Number.isFinite(minorNum) ? minorNum : null,
          declared_value_currency: minorNum !== null ? declaredCurrency.trim().toUpperCase() : null,
        },
        'true'
      );
      pushToast('Variant customs metadata updated (merchant-managed).', 'success');
    } catch (err) {
      pushToast(err instanceof Error ? err.message : 'Failed to save customs metadata', 'danger');
    } finally {
      setSavingCustoms(false);
    }
  };

  if (loading) {
    return (
      <div className="stack-md">
        <PageHeader
          title="Localization & Global Experience"
          subtitle="Manage store languages, catalog translations, IANA timezone, and customs metadata."
        />
        <LoadingSkeleton rows={6} />
      </div>
    );
  }

  return (
    <div className="stack-md" data-testid="admin-localization-page">
      <PageHeader
        title="Localization & Global Experience"
        subtitle="Configure BCP 47 locales, RTL-ready storefront presentation, canonical-ID catalog translations, IANA timezone, and merchant customs metadata."
        actions={
          <div className="row" style={{ gap: 8 }}>
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => void handleExport()}>
              <FileDown size={15} aria-hidden="true" /> Export JSON
            </button>
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => void loadAll()}>
              <RefreshCw size={15} aria-hidden="true" /> Refresh
            </button>
          </div>
        }
      />

      {error ? (
        <div className="card" role="alert" style={{ borderColor: 'var(--status-danger-solid)' }}>
          <strong>Error:</strong> {error}
        </div>
      ) : null}

      {/* Governance / Market-Readiness Guardrail Banner */}
      <div className="card" style={{ borderLeft: '4px solid var(--status-warning-solid)' }}>
        <div className="row" style={{ gap: 10, alignItems: 'flex-start' }}>
          <AlertTriangle size={18} color="var(--status-warning-solid)" aria-hidden="true" />
          <div style={{ fontSize: 13 }}>
            <strong>Localization Is Not Commercial Market Activation:</strong> Enabling a locale or
            publishing catalog translations does <strong>not</strong> activate any commercial country
            (<code className="mono">COUNTRIES_MARKED_SUPPORTED: 0</code>), convert transaction currency,
            or bypass merchant market-access, tax, payment, or privacy controls.
          </div>
        </div>
      </div>

      {/* Store Localization & Timezone Settings */}
      <section className="card stack-md" aria-label="Store localization settings">
        <div className="row" style={{ justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
          <div className="row" style={{ gap: 8 }}>
            <Globe2 size={18} aria-hidden="true" />
            <h2 style={{ margin: 0, fontSize: '1.1rem' }}>Store Languages &amp; IANA Timezone</h2>
          </div>
          {settings ? (
            <Badge variant="neutral">
              {settings.default_timezone} · {settings.enabled_locales.length} enabled
            </Badge>
          ) : null}
        </div>

        <form onSubmit={handleSaveSettings} className="stack-md">
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: 12 }}>
            <div>
              <label htmlFor="loc-default" className="form-label">
                Default Locale (BCP 47)
              </label>
              <input
                id="loc-default"
                data-testid="loc-default-input"
                className="input"
                value={defaultLocale}
                onChange={(e) => setDefaultLocale(e.target.value)}
                required
              />
            </div>
            <div>
              <label htmlFor="loc-fallback" className="form-label">
                Fallback Locale
              </label>
              <input
                id="loc-fallback"
                data-testid="loc-fallback-input"
                className="input"
                value={fallbackLocale}
                onChange={(e) => setFallbackLocale(e.target.value)}
                required
              />
            </div>
            <div>
              <label htmlFor="loc-timezone" className="form-label">
                Store Operations Timezone (IANA)
              </label>
              <input
                id="loc-timezone"
                data-testid="loc-timezone-input"
                list="iana-tz-suggestions"
                className="input"
                value={storeTimezone}
                onChange={(e) => setStoreTimezone(e.target.value)}
                required
              />
              <datalist id="iana-tz-suggestions">
                {SUGGESTED_TIMEZONES.map((tz) => (
                  <option key={tz} value={tz} />
                ))}
              </datalist>
            </div>
          </div>

          <div>
            <label htmlFor="loc-enabled" className="form-label">
              Enabled Locales (comma-separated BCP 47 tags; e.g. en-US, vi-VN, ja-JP, ar-SA)
            </label>
            <input
              id="loc-enabled"
              data-testid="loc-enabled-input"
              className="input"
              value={enabledLocalesCsv}
              onChange={(e) => setEnabledLocalesCsv(e.target.value)}
              required
            />
          </div>

          <div className="row" style={{ justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
            <label className="row" style={{ gap: 8, cursor: 'pointer' }}>
              <input
                type="checkbox"
                data-testid="loc-switcher-checkbox"
                checked={switcherEnabled}
                onChange={(e) => setSwitcherEnabled(e.target.checked)}
              />
              <span>Show storefront language switcher</span>
            </label>

            <span style={{ fontSize: 12, color: 'var(--text-secondary)' }} className="row">
              <Clock size={14} aria-hidden="true" />
              <span>
                DST preview (2026-07-15T12:00:00Z):{' '}
                <strong data-testid="loc-tz-preview">{previewTimestampInTz(storeTimezone, defaultLocale)}</strong>
              </span>
            </span>
          </div>

          <div>
            <button
              type="submit"
              className="btn btn-primary btn-sm"
              disabled={savingSettings}
              data-testid="save-localization-settings-btn"
            >
              {savingSettings ? 'Saving...' : 'Save Localization Settings'}
            </button>
          </div>
        </form>
      </section>

      {/* Catalog Translations Editor & Workflow */}
      <section className="card stack-md" aria-label="Catalog translations">
        <div className="row" style={{ justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
          <div className="row" style={{ gap: 8 }}>
            <Languages size={18} aria-hidden="true" />
            <h2 style={{ margin: 0, fontSize: '1.1rem' }}>Localized Catalog &amp; Translation Workflow</h2>
          </div>
          {translations ? (
            <div className="row" style={{ gap: 6, flexWrap: 'wrap' }} data-testid="translation-completeness">
              <Badge variant="neutral">Total: {translations.completeness.total}</Badge>
              <Badge variant="success">Published: {translations.completeness.published}</Badge>
              <Badge variant="warning">Approved: {translations.completeness.approved}</Badge>
              <Badge variant="neutral">Draft: {translations.completeness.draft}</Badge>
            </div>
          ) : null}
        </div>

        <form onSubmit={handleUpsertTranslation} className="stack-md">
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(190px, 1fr))', gap: 10 }}>
            <div>
              <label htmlFor="tr-entity-type" className="form-label">
                Entity Type
              </label>
              <select
                id="tr-entity-type"
                className="input"
                value={entityType}
                onChange={(e) => setEntityType(e.target.value as TranslationEntityType)}
              >
                {ENTITY_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label htmlFor="tr-entity-id" className="form-label">
                Canonical Entity UUID
              </label>
              <input
                id="tr-entity-id"
                data-testid="tr-entity-id-input"
                list="store-product-ids"
                className="input mono"
                value={entityId}
                onChange={(e) => setEntityId(e.target.value)}
                placeholder="Canonical product/entity UUID"
                required
              />
              <datalist id="store-product-ids">
                {products.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.title} ({p.handle})
                  </option>
                ))}
              </datalist>
            </div>

            <div>
              <label htmlFor="tr-locale" className="form-label">
                Target Locale
              </label>
              <input
                id="tr-locale"
                data-testid="tr-locale-input"
                className="input"
                value={localeCode}
                onChange={(e) => setLocaleCode(e.target.value)}
                placeholder="vi-VN"
                required
              />
            </div>

            <div>
              <label htmlFor="tr-status" className="form-label">
                Workflow Status
              </label>
              <select
                id="tr-status"
                data-testid="tr-status-select"
                className="input"
                value={status}
                onChange={(e) => setStatus(e.target.value as TranslationStatus)}
              >
                <option value="draft">draft</option>
                <option value="needs_review">needs_review</option>
                <option value="approved">approved</option>
                <option value="published">published</option>
              </select>
            </div>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 10 }}>
            <div>
              <label htmlFor="tr-title" className="form-label">
                Localized Title
              </label>
              <input
                id="tr-title"
                data-testid="tr-title-input"
                className="input"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="Áo thun cổ điển"
              />
            </div>
            <div>
              <label htmlFor="tr-slug" className="form-label">
                Localized URL Slug (optional)
              </label>
              <input
                id="tr-slug"
                data-testid="tr-slug-input"
                className="input mono"
                value={slug}
                onChange={(e) => setSlug(e.target.value)}
                placeholder="ao-thun-co-dien"
              />
            </div>
            <div>
              <label htmlFor="tr-seo-title" className="form-label">
                Localized SEO Title
              </label>
              <input
                id="tr-seo-title"
                className="input"
                value={seoTitle}
                onChange={(e) => setSeoTitle(e.target.value)}
                placeholder="Optional meta title"
              />
            </div>
            <div>
              <label htmlFor="tr-seo-desc" className="form-label">
                Localized SEO Description
              </label>
              <input
                id="tr-seo-desc"
                className="input"
                value={seoDescription}
                onChange={(e) => setSeoDescription(e.target.value)}
                placeholder="Optional meta description"
              />
            </div>
          </div>

          <label className="row" style={{ gap: 8, cursor: 'pointer', fontSize: 13 }}>
            <input
              type="checkbox"
              data-testid="tr-machine-checkbox"
              checked={isMachineGenerated}
              onChange={(e) => setIsMachineGenerated(e.target.checked)}
            />
            <span>
              Mark as machine-generated (cannot be published until explicitly approved by merchant staff)
            </span>
          </label>

          <div>
            <button
              type="submit"
              className="btn btn-primary btn-sm"
              disabled={savingTranslation}
              data-testid="save-translation-btn"
            >
              {savingTranslation ? 'Saving...' : 'Save Translation'}
            </button>
          </div>
        </form>

        {translations && translations.items.length > 0 ? (
          <div style={{ overflowX: 'auto' }}>
            <table className="table" data-testid="translations-table">
              <thead>
                <tr>
                  <th>Entity</th>
                  <th>Locale</th>
                  <th>Title / Slug</th>
                  <th>Status</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {translations.items.map((tr) => (
                  <tr key={tr.id} data-testid={`translation-row-${tr.locale_code}`}>
                    <td>
                      <div className="mono" style={{ fontSize: 12 }}>
                        {tr.entity_type}
                      </div>
                      <div className="mono" style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
                        {tr.entity_id.slice(0, 8)}…
                      </div>
                    </td>
                    <td className="mono">{tr.locale_code}</td>
                    <td>
                      <div>{tr.title ?? '—'}</div>
                      {tr.slug ? (
                        <div className="mono" style={{ fontSize: 11, color: 'var(--text-secondary)' }}>
                          /{tr.locale_code}/products/{tr.slug}
                        </div>
                      ) : null}
                    </td>
                    <td>
                      <Badge variant={badgeForTranslationStatus(tr.status)}>{tr.status}</Badge>
                      {tr.is_machine_generated ? (
                        <span style={{ marginLeft: 6, fontSize: 11, color: 'var(--text-secondary)' }}>
                          (machine)
                        </span>
                      ) : null}
                    </td>
                    <td>
                      <div className="row" style={{ gap: 6 }}>
                        {tr.status !== 'approved' && tr.status !== 'published' ? (
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            data-testid={`approve-translation-${tr.locale_code}`}
                            onClick={() => void handleApprove(tr)}
                          >
                            <CheckCircle2 size={14} aria-hidden="true" /> Approve
                          </button>
                        ) : null}
                        {tr.status !== 'published' ? (
                          <button
                            type="button"
                            className="btn btn-primary btn-sm"
                            data-testid={`publish-translation-${tr.locale_code}`}
                            onClick={() => void handlePublish(tr)}
                          >
                            <Send size={14} aria-hidden="true" /> Publish
                          </button>
                        ) : null}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p style={{ margin: 0, fontSize: 13, color: 'var(--text-secondary)' }}>
            No localized catalog translations saved yet. Default-language product fields remain intact.
          </p>
        )}
      </section>

      {/* Variant Customs Metadata */}
      <section className="card stack-md" aria-label="Variant customs metadata">
        <div className="row" style={{ gap: 8 }}>
          <PackageCheck size={18} aria-hidden="true" />
          <h2 style={{ margin: 0, fontSize: '1.1rem' }}>International Shipping &amp; Variant Customs Metadata</h2>
        </div>
        <p style={{ margin: 0, fontSize: 13, color: 'var(--text-secondary)' }}>
          Merchant-managed customs metadata only (country of origin, HS tariff code, customs description,
          and exact minor-unit declared value). FERQORA does <strong>not</strong> verify HS code legality,
          calculate import duties, or claim automated customs clearance.
        </p>

        <form onSubmit={handleSaveCustoms} className="stack-md">
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 10 }}>
            <div>
              <label htmlFor="customs-variant-id" className="form-label">
                Variant UUID
              </label>
              <input
                id="customs-variant-id"
                data-testid="customs-variant-input"
                className="input mono"
                value={customsVariantId}
                onChange={(e) => setCustomsVariantId(e.target.value)}
                required
              />
            </div>
            <div>
              <label htmlFor="customs-origin" className="form-label">
                Country of Origin (ISO 3166-1)
              </label>
              <input
                id="customs-origin"
                data-testid="customs-origin-input"
                className="input mono"
                maxLength={2}
                value={originCountry}
                onChange={(e) => setOriginCountry(e.target.value.toUpperCase())}
              />
            </div>
            <div>
              <label htmlFor="customs-hs" className="form-label">
                HS Tariff Code (6–12 digits)
              </label>
              <input
                id="customs-hs"
                data-testid="customs-hs-input"
                className="input mono"
                value={hsCode}
                onChange={(e) => setHsCode(e.target.value)}
                placeholder="6109.10"
              />
            </div>
            <div>
              <label htmlFor="customs-desc" className="form-label">
                Customs Description
              </label>
              <input
                id="customs-desc"
                data-testid="customs-desc-input"
                className="input"
                value={customsDesc}
                onChange={(e) => setCustomsDesc(e.target.value)}
                placeholder="Cotton knitted T-shirt"
              />
            </div>
            <div>
              <label htmlFor="customs-val-minor" className="form-label">
                Declared Value (minor units)
              </label>
              <input
                id="customs-val-minor"
                className="input mono"
                value={declaredMinor}
                onChange={(e) => setDeclaredMinor(e.target.value)}
              />
            </div>
            <div>
              <label htmlFor="customs-val-ccy" className="form-label">
                Declared Currency (ISO 4217)
              </label>
              <input
                id="customs-val-ccy"
                className="input mono"
                maxLength={3}
                value={declaredCurrency}
                onChange={(e) => setDeclaredCurrency(e.target.value.toUpperCase())}
              />
            </div>
          </div>

          <div>
            <button
              type="submit"
              className="btn btn-secondary btn-sm"
              disabled={savingCustoms}
              data-testid="save-customs-btn"
            >
              {savingCustoms ? 'Saving...' : 'Save Customs Metadata'}
            </button>
          </div>
        </form>
      </section>
    </div>
  );
};
