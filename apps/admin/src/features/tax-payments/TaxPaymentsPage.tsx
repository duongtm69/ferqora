import React, { useCallback, useEffect, useState } from 'react';
import { ShieldCheck, Globe2, CreditCard, RefreshCw, AlertTriangle } from 'lucide-react';
import type {
  AdminPaymentProvidersResponse,
  TaxCalculationAuditView,
  TaxJurisdictionConfigView,
  TaxJurisdictionStatus,
  TaxProviderConfigView,
} from '@ferqora/sdk';
import { useAuth } from '../auth/AuthContext';
import { useToast } from '../../components/ToastContext';
import { Badge, LoadingSkeleton, PageHeader } from '../../components/ui';

const STATUS_OPTIONS: readonly TaxJurisdictionStatus[] = [
  'not_configured',
  'pending_review',
  'test_only',
  'approved_for_activation',
  'active',
  'blocked',
];

const REGIME_OPTIONS = [
  'vat',
  'sales_tax',
  'gst',
  'consumption_tax',
  'digital_services_tax',
  'zero_tax',
] as const;

export const TaxPaymentsPage: React.FC = () => {
  const { client, ensureStepUp } = useAuth();
  const { pushToast } = useToast();

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [jurisdictions, setJurisdictions] = useState<readonly TaxJurisdictionConfigView[]>([]);
  const [activeJurisdictions, setActiveJurisdictions] = useState(0);
  const [taxProviders, setTaxProviders] = useState<readonly TaxProviderConfigView[]>([]);
  const [paymentData, setPaymentData] = useState<AdminPaymentProvidersResponse | null>(null);
  const [taxAudits, setTaxAudits] = useState<readonly TaxCalculationAuditView[]>([]);

  // Jurisdiction editor form
  const [countryCode, setCountryCode] = useState('US');
  const [regionCode, setRegionCode] = useState('');
  const [jurisStatus, setJurisStatus] = useState<TaxJurisdictionStatus>('test_only');
  const [taxRegime, setTaxRegime] = useState<string>('sales_tax');
  const [taxInclusive, setTaxInclusive] = useState(false);
  const [reverseCharge, setReverseCharge] = useState(false);
  const [savingJuris, setSavingJuris] = useState(false);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [jRes, tpRes, pRes, aRes] = await Promise.all([
        client.adminListTaxJurisdictions(),
        client.adminListTaxProviders(),
        client.adminListPaymentProviders(),
        client.adminListTaxAudits({ limit: 25 }),
      ]);
      setJurisdictions(jRes.items ?? []);
      setActiveJurisdictions(jRes.active_jurisdictions_count ?? 0);
      setTaxProviders(tpRes.configured_providers ?? []);
      setPaymentData(pRes);
      setTaxAudits(aRes.items ?? []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load global tax & payment architecture');
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleSaveJurisdiction = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingJuris(true);
    setError(null);
    try {
      const stepUpOk = await ensureStepUp('Update tax jurisdiction governance');
      if (!stepUpOk) {
        setSavingJuris(false);
        return;
      }
      await client.adminUpsertTaxJurisdiction(
        countryCode.trim().toUpperCase(),
        {
          region_code: regionCode.trim().toUpperCase() || undefined,
          status: jurisStatus,
          tax_regime: taxRegime,
          tax_inclusive: taxInclusive,
          supports_b2b_reverse_charge: reverseCharge,
        },
        'true'
      );
      pushToast(`Saved tax governance for ${countryCode.trim().toUpperCase()}`, 'success');
      await loadAll();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to save jurisdiction governance';
      setError(msg);
      pushToast(msg, 'danger');
    } finally {
      setSavingJuris(false);
    }
  };

  if (loading) {
    return (
      <div className="stack-lg">
        <PageHeader
          title="Global Tax & Payment Architecture"
          subtitle="Provider-independent tax governance, capability matrices, and presentment/settlement controls."
        />
        <LoadingSkeleton rows={6} />
      </div>
    );
  }

  return (
    <div className="stack-lg" data-testid="tax-payments-architecture-page">
      <PageHeader
        title="Global Tax & Payment Architecture"
        subtitle="Fail-closed jurisdiction tax governance, provider-independent payment capabilities, and zero-PII calculation audits."
        actions={
          <button type="button" className="btn btn-secondary btn-sm" onClick={() => void loadAll()}>
            <RefreshCw size={15} aria-hidden="true" />
            Refresh
          </button>
        }
      />

      {error ? (
        <div className="card" role="alert" style={{ borderColor: 'var(--status-danger-solid)' }}>
          <div className="row" style={{ gap: 8, color: 'var(--status-danger-solid)' }}>
            <AlertTriangle size={18} aria-hidden="true" />
            <span>{error}</span>
          </div>
        </div>
      ) : null}

      {/* Governance Summary Banner */}
      <section className="card stack-md" data-testid="tax-payments-governance-summary">
        <div className="row" style={{ justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
          <div className="row" style={{ gap: 8 }}>
            <ShieldCheck size={18} aria-hidden="true" />
            <h2 style={{ fontSize: '1.05rem' }}>Activation &amp; Readiness Guardrails</h2>
          </div>
          <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
            <Badge variant={activeJurisdictions > 0 ? 'warning' : 'neutral'}>
              Active Tax Jurisdictions: {activeJurisdictions}
            </Badge>
            <Badge variant={(paymentData?.production_providers_active ?? 0) > 0 ? 'warning' : 'neutral'}>
              Production Payment Providers Active: {paymentData?.production_providers_active ?? 0}
            </Badge>
            <Badge variant="neutral">
              Capability Version: {paymentData?.capability_version ?? 'p5-12c-v1'}
            </Badge>
          </div>
        </div>
        <p style={{ color: 'var(--text-secondary)', fontSize: 13 }}>
          Unconfigured tax jurisdictions fail closed with <code className="mono">TAX_CONFIGURATION_REQUIRED</code>.
          Promoting any tax jurisdiction or payment provider to <code className="mono">active</code> requires explicit
          owner authorization and specialist/external verification references.
        </p>
      </section>

      {/* Tax Jurisdiction Governance */}
      <section className="card stack-md" data-testid="tax-jurisdictions-section">
        <div className="row" style={{ gap: 8 }}>
          <Globe2 size={18} aria-hidden="true" />
          <h2 style={{ fontSize: '1.05rem' }}>Tax Jurisdiction Governance</h2>
        </div>

        <form onSubmit={(e) => void handleSaveJurisdiction(e)} className="row" style={{ flexWrap: 'wrap', gap: 10, alignItems: 'flex-end' }}>
          <label className="stack-xs">
            <span style={{ fontSize: 12 }}>Country (ISO-2)</span>
            <input
              type="text"
              className="input"
              value={countryCode}
              onChange={(e) => setCountryCode(e.target.value)}
              maxLength={2}
              style={{ width: 88 }}
              data-testid="tax-juris-country-input"
              required
            />
          </label>
          <label className="stack-xs">
            <span style={{ fontSize: 12 }}>Region (optional)</span>
            <input
              type="text"
              className="input"
              value={regionCode}
              onChange={(e) => setRegionCode(e.target.value)}
              placeholder="CA"
              style={{ width: 100 }}
            />
          </label>
          <label className="stack-xs">
            <span style={{ fontSize: 12 }}>Lifecycle Status</span>
            <select
              className="input"
              value={jurisStatus}
              onChange={(e) => setJurisStatus(e.target.value as TaxJurisdictionStatus)}
              data-testid="tax-juris-status-select"
            >
              {STATUS_OPTIONS.map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>
          </label>
          <label className="stack-xs">
            <span style={{ fontSize: 12 }}>Tax Regime</span>
            <select
              className="input"
              value={taxRegime}
              onChange={(e) => setTaxRegime(e.target.value)}
              data-testid="tax-juris-regime-select"
            >
              {REGIME_OPTIONS.map((r) => (
                <option key={r} value={r}>{r}</option>
              ))}
            </select>
          </label>
          <label className="row" style={{ gap: 6, fontSize: 13 }}>
            <input type="checkbox" checked={taxInclusive} onChange={(e) => setTaxInclusive(e.target.checked)} />
            Tax inclusive
          </label>
          <label className="row" style={{ gap: 6, fontSize: 13 }}>
            <input type="checkbox" checked={reverseCharge} onChange={(e) => setReverseCharge(e.target.checked)} />
            B2B reverse charge
          </label>
          <button
            type="submit"
            className="btn btn-primary btn-sm"
            disabled={savingJuris}
            data-testid="tax-juris-save-btn"
          >
            {savingJuris ? 'Saving…' : 'Save Governance'}
          </button>
        </form>

        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Country</th>
                <th>Region</th>
                <th>Status</th>
                <th>Regime</th>
                <th>Provider</th>
                <th>Rule Ver</th>
                <th>Inclusive</th>
              </tr>
            </thead>
            <tbody>
              {jurisdictions.length === 0 ? (
                <tr>
                  <td colSpan={7} style={{ color: 'var(--text-secondary)' }}>
                    No jurisdictions configured yet (all destinations fail closed with TAX_CONFIGURATION_REQUIRED).
                  </td>
                </tr>
              ) : (
                jurisdictions.map((j) => (
                  <tr key={j.id}>
                    <td className="mono">{j.country_code}</td>
                    <td className="mono">{j.region_code || '—'}</td>
                    <td>
                      <Badge variant={j.status === 'active' ? 'success' : j.status === 'blocked' ? 'danger' : 'neutral'}>
                        {j.status}
                      </Badge>
                    </td>
                    <td className="mono">{j.tax_regime}</td>
                    <td className="mono">{j.provider_id}</td>
                    <td className="mono">v{j.rule_version}</td>
                    <td>{j.tax_inclusive ? 'Yes' : 'No'}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Payment Provider Capabilities Matrix */}
      <section className="card stack-md" data-testid="payment-providers-section">
        <div className="row" style={{ gap: 8 }}>
          <CreditCard size={18} aria-hidden="true" />
          <h2 style={{ fontSize: '1.05rem' }}>Payment Provider Capability Matrix</h2>
        </div>

        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Provider</th>
                <th>Lifecycle</th>
                <th>Methods</th>
                <th>Currencies Scope</th>
                <th>Wire Encoding</th>
              </tr>
            </thead>
            <tbody>
              {(paymentData?.descriptors ?? []).map((d) => {
                const cfg = paymentData?.configured_providers.find((c) => c.provider_id === d.provider_id);
                return (
                  <tr key={d.provider_id} data-testid={`provider-row-${d.provider_id}`}>
                    <td>
                      <strong>{d.display_name}</strong>
                      <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{d.catalog_scope_note}</div>
                    </td>
                    <td>
                      <Badge variant={cfg?.lifecycle_state === 'active' ? 'success' : 'neutral'}>
                        {cfg?.lifecycle_state ?? d.default_lifecycle_state}
                      </Badge>
                    </td>
                    <td className="mono">{d.supported_payment_methods.join(', ')}</td>
                    <td className="mono">
                      {d.supports_all_active_iso_currencies
                        ? 'All 155 active ISO 4217 (offline)'
                        : `${d.supported_presentment_currencies.length} vetted adapter currencies`}
                    </td>
                    <td style={{ fontSize: 12 }}>{d.wire_encoding_note}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* Configured Tax Providers & Recent Tax Calculation Audits */}
      <section className="card stack-md" data-testid="tax-audits-section">
        <h2 style={{ fontSize: '1.05rem' }}>
          Tax Providers ({taxProviders.length}) &amp; Recent Data-Minimized Tax Audits ({taxAudits.length})
        </h2>
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Calc Ref</th>
                <th>Event</th>
                <th>Country</th>
                <th>Currency</th>
                <th>Outcome</th>
                <th>Tax Minor</th>
                <th>Provider / Ver</th>
              </tr>
            </thead>
            <tbody>
              {taxAudits.length === 0 ? (
                <tr>
                  <td colSpan={7} style={{ color: 'var(--text-secondary)' }}>
                    No tax calculation audits recorded yet.
                  </td>
                </tr>
              ) : (
                taxAudits.map((a) => (
                  <tr key={a.id}>
                    <td className="mono">{a.calculation_ref}</td>
                    <td className="mono">{a.event_kind}</td>
                    <td className="mono">{a.destination_country}</td>
                    <td className="mono">{a.currency_code}</td>
                    <td>
                      <Badge variant="neutral">{a.applicability_outcome}</Badge>
                    </td>
                    <td className="mono">{a.tax_total_minor}</td>
                    <td className="mono">{a.provider_id} v{a.rule_version}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
