import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeftRight,
  Clock,
  Coins,
  PlusCircle,
  RefreshCw,
  ShieldAlert,
  Sliders,
} from 'lucide-react';
import type {
  AdminFxProvidersResponse,
  CurrencyCode,
  FxAuditEventRecord,
  FxFeeRecipient,
  FxRateObservationRecord,
  FxRateType,
  RoundingMode,
  StoreFxPolicyRecord,
} from '@ferqora/sdk';
import { convertMoneyWithExactRate, formatMoneyLocalized } from '@ferqora/sdk';
import { useAuth } from '../auth/AuthContext';
import { useToast } from '../../components/ToastContext';
import { Badge, LoadingSkeleton, PageHeader } from '../../components/ui';

const SUPPORTED_ROUNDING_MODES: readonly RoundingMode[] = [
  'half_even',
  'half_up',
  'floor',
  'ceil',
];

const FEE_RECIPIENTS: readonly FxFeeRecipient[] = [
  'none',
  'merchant',
  'platform',
  'provider',
];

const RATE_TYPES: readonly FxRateType[] = [
  'reference_rate',
  'indicative_rate',
  'executable_rate',
];

export const FxCurrencyPage: React.FC = () => {
  const { client, ensureStepUp } = useAuth();
  const { pushToast } = useToast();

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [providersRes, setProvidersRes] = useState<AdminFxProvidersResponse | null>(null);
  const [policy, setPolicy] = useState<StoreFxPolicyRecord | null>(null);
  const [observations, setObservations] = useState<readonly FxRateObservationRecord[]>([]);
  const [audits, setAudits] = useState<readonly FxAuditEventRecord[]>([]);

  // Store FX policy form state
  const [baseCurrency, setBaseCurrency] = useState<CurrencyCode>('USD');
  const [allowedDisplayCsv, setAllowedDisplayCsv] = useState('USD, EUR, GBP, JPY, VND, KWD');
  const [allowedTransactionCsv, setAllowedTransactionCsv] = useState('USD');
  const [displayEnabled, setDisplayEnabled] = useState(false);
  const [transactionEnabled, setTransactionEnabled] = useState(false);
  const [triangulationEnabled, setTriangulationEnabled] = useState(false);
  const [triangulationPivot, setTriangulationPivot] = useState('USD');
  const [roundingMode, setRoundingMode] = useState<RoundingMode>('half_even');
  const [spreadBps, setSpreadBps] = useState('0');
  const [fixedFeeMinor, setFixedFeeMinor] = useState('0');
  const [fixedFeeCurrency, setFixedFeeCurrency] = useState('EUR');
  const [proportionalFeeBps, setProportionalFeeBps] = useState('0');
  const [feeRecipient, setFeeRecipient] = useState<FxFeeRecipient>('none');
  const [savingPolicy, setSavingPolicy] = useState(false);

  // Synthetic TEST_ONLY Rate Observation form state
  const [obsProviderCode] = useState('ferqora_synthetic_test_fx_v1');
  const [obsBaseCurrency, setObsBaseCurrency] = useState<CurrencyCode>('USD');
  const [obsQuoteCurrency, setObsQuoteCurrency] = useState<CurrencyCode>('EUR');
  const [obsRateStr, setObsRateStr] = useState('0.925000');
  const [obsRateType, setObsRateType] = useState<FxRateType>('indicative_rate');
  const [obsSourceVersion, setObsSourceVersion] = useState('synthetic-p5-12f-v1');
  const [obsTtlSeconds, setObsTtlSeconds] = useState('3600');
  const [savingObs, setSavingObs] = useState(false);

  // Live Zero-Float Conversion Preview Calculator
  const [calcSourceMinor, setCalcSourceMinor] = useState('10000');
  const [calcSourceCurrency, setCalcSourceCurrency] = useState<CurrencyCode>('USD');
  const [calcTargetCurrency, setCalcTargetCurrency] = useState<CurrencyCode>('EUR');
  const [calcRateStr, setCalcRateStr] = useState('0.925');

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [provData, policyData, obsData, auditData] = await Promise.all([
        client.adminListFxProviders(),
        client.adminGetFxPolicy(),
        client.adminListFxRates(),
        client.adminListFxAudits(),
      ]);
      setProvidersRes(provData);
      setPolicy(policyData);
      setBaseCurrency(policyData.base_currency);
      setAllowedDisplayCsv(policyData.allowed_display_currencies.join(', '));
      setAllowedTransactionCsv(policyData.allowed_transaction_currencies.join(', '));
      setDisplayEnabled(policyData.display_conversion_enabled);
      setTransactionEnabled(policyData.transaction_conversion_enabled);
      setTriangulationEnabled(policyData.triangulation_enabled);
      setTriangulationPivot(policyData.triangulation_pivot_currency ?? 'USD');
      setRoundingMode(policyData.rounding_mode);
      setSpreadBps(String(policyData.spread_bps));
      setFixedFeeMinor(String(policyData.fixed_fee_minor));
      setFixedFeeCurrency(policyData.fixed_fee_currency ?? 'EUR');
      setProportionalFeeBps(String(policyData.proportional_fee_bps));
      setFeeRecipient(policyData.fee_recipient);
      setObservations(obsData.items);
      setAudits(auditData.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load FX governance state');
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleSavePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    const ok = await ensureStepUp('Update Store FX Policy');
    if (!ok) return;
    setSavingPolicy(true);
    try {
      const allowedDisplay = allowedDisplayCsv
        .split(',')
        .map((c) => c.trim().toUpperCase())
        .filter(Boolean);
      const allowedTx = allowedTransactionCsv
        .split(',')
        .map((c) => c.trim().toUpperCase())
        .filter(Boolean);
      const parsedFixedFee = Number.parseInt(fixedFeeMinor, 10) || 0;
      const updated = await client.adminUpsertFxPolicy(
        {
          base_currency: baseCurrency,
          allowed_display_currencies: allowedDisplay,
          allowed_transaction_currencies: allowedTx,
          display_conversion_enabled: displayEnabled,
          transaction_conversion_enabled: transactionEnabled,
          triangulation_enabled: triangulationEnabled,
          triangulation_pivot_currency: triangulationEnabled ? triangulationPivot : null,
          rounding_mode: roundingMode,
          spread_bps: Number.parseInt(spreadBps, 10) || 0,
          fixed_fee_minor: parsedFixedFee,
          fixed_fee_currency: parsedFixedFee > 0 ? fixedFeeCurrency.trim().toUpperCase() : null,
          proportional_fee_bps: Number.parseInt(proportionalFeeBps, 10) || 0,
          fee_recipient: feeRecipient,
        },
        'true'
      );
      setPolicy(updated);
      pushToast(`FX Policy saved (v${updated.policy_version})`, 'success');
      const auditData = await client.adminListFxAudits();
      setAudits(auditData.items);
    } catch (err) {
      pushToast(err instanceof Error ? err.message : 'Failed to save FX policy', 'danger');
    } finally {
      setSavingPolicy(false);
    }
  };

  const handleRecordObservation = async (e: React.FormEvent) => {
    e.preventDefault();
    const ok = await ensureStepUp('Record TEST_ONLY FX Rate Observation');
    if (!ok) return;
    setSavingObs(true);
    try {
      await client.adminRecordFxRate(
        {
          provider_code: obsProviderCode,
          base_currency: obsBaseCurrency,
          quote_currency: obsQuoteCurrency,
          rate_decimal_str: obsRateStr.trim(),
          rate_type: obsRateType,
          source_version: obsSourceVersion.trim(),
          provenance_tag: 'TEST_ONLY',
          is_synthetic_test_only: true,
          ttl_seconds: Number.parseInt(obsTtlSeconds, 10) || 3600,
        },
        'true'
      );
      pushToast(
        `Recorded TEST_ONLY ${obsRateType} for 1 ${obsBaseCurrency} = ${obsRateStr} ${obsQuoteCurrency}`,
        'success'
      );
      const [obsData, auditData] = await Promise.all([
        client.adminListFxRates(),
        client.adminListFxAudits(),
      ]);
      setObservations(obsData.items);
      setAudits(auditData.items);
    } catch (err) {
      pushToast(err instanceof Error ? err.message : 'Failed to record FX rate observation', 'danger');
    } finally {
      setSavingObs(false);
    }
  };

  let calcPreviewText = 'Enter valid currency pair and exact decimal rate';
  try {
    const minor = Number.parseInt(calcSourceMinor, 10);
    if (Number.isSafeInteger(minor) && minor >= 0) {
      const converted = convertMoneyWithExactRate(
        { amount_minor: minor, currency: calcSourceCurrency },
        calcTargetCurrency,
        calcRateStr.trim(),
        roundingMode
      );
      calcPreviewText = `${formatMoneyLocalized({ amount_minor: minor, currency: calcSourceCurrency })} -> ${formatMoneyLocalized(converted)} (${converted.amount_minor} minor units, ${roundingMode})`;
    }
  } catch (err) {
    calcPreviewText = err instanceof Error ? err.message : 'Invalid preview parameters';
  }

  if (loading) {
    return <LoadingSkeleton rows={7} />;
  }

  return (
    <div className="stack-lg" data-testid="admin-fx-currency-page">
      <PageHeader
        title="FX & Currency Conversion Engine"
        subtitle="Zero-float foreign exchange domain, separate display vs transaction vs settlement conversion, spread/fee transparency, and TEST_ONLY synthetic rate governance (P5-12F)."
        actions={
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => void loadAll()}
            data-testid="refresh-fx-governance-btn"
          >
            <RefreshCw size={15} aria-hidden="true" />
            <span>Refresh</span>
          </button>
        }
      />

      {error && (
        <div className="card" role="alert" style={{ borderColor: 'var(--status-danger-solid)' }}>
          <div className="row" style={{ gap: 8 }}>
            <AlertTriangle size={18} color="var(--status-danger-solid)" />
            <strong>{error}</strong>
          </div>
        </div>
      )}

      {/* Governance Safeguard Banner */}
      <div
        className="card stack-sm"
        data-testid="fx-governance-safeguard-banner"
        style={{
          borderLeft: '4px solid var(--status-warning-solid)',
          background: 'var(--surface-subtle)',
        }}
      >
        <div className="row" style={{ justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
          <div className="row" style={{ gap: 8 }}>
            <ShieldAlert size={18} color="var(--status-warning-solid)" aria-hidden="true" />
            <strong>Global FX Production Safeguard — Local Engineering Mode Only</strong>
          </div>
          <div className="row" style={{ gap: 6, flexWrap: 'wrap' }}>
            <Badge variant="warning">
              PRODUCTION_FX_PROVIDERS_ACTIVE: {providersRes?.production_fx_providers_active ?? 0}
            </Badge>
            <Badge variant="neutral">
              REAL_FX_API_CALLS: {providersRes?.real_fx_api_calls ?? 0}
            </Badge>
            <Badge variant="neutral">
              REAL_FX_CONVERSIONS_EXECUTED: {providersRes?.real_fx_conversions_executed ?? 0}
            </Badge>
            <Badge variant="warning">PRODUCTION_PAYMENT_PROVIDERS_ACTIVE: 0</Badge>
            <Badge variant="warning">COUNTRIES_MARKED_SUPPORTED: 0</Badge>
          </div>
        </div>
        <p style={{ fontSize: '0.875rem', color: 'var(--text-secondary)', margin: 0 }}>
          Production foreign-exchange conversion is disabled until FX provider activation, payment
          provider capability, tax jurisdiction readiness, and country readiness are explicitly
          authorized. Reference or indicative rates can never silently become executable checkout
          rates, and all local rate observations are strictly tagged{' '}
          <code className="mono">TEST_ONLY</code>.
        </p>
      </div>

      {/* Section 1: FX Providers & Freshness */}
      <section className="card stack-md" aria-labelledby="fx-providers-heading">
        <div className="row" style={{ justifyContent: 'space-between' }}>
          <div className="row" style={{ gap: 8 }}>
            <ArrowLeftRight size={18} aria-hidden="true" />
            <h2 id="fx-providers-heading" style={{ fontSize: '1.1rem', margin: 0 }}>
              FX Rate Sources &amp; Provider Freshness
            </h2>
          </div>
          <Badge variant="neutral">{providersRes?.items.length ?? 0} Registered Source(s)</Badge>
        </div>

        <div className="table-wrap">
          <table className="data-table" data-testid="fx-providers-table">
            <thead>
              <tr>
                <th>Provider Code</th>
                <th>Display Name</th>
                <th>Rate Capability</th>
                <th>Lifecycle</th>
                <th>Health</th>
                <th>Freshness TTL (Ref / Exec)</th>
                <th>Provenance</th>
              </tr>
            </thead>
            <tbody>
              {(providersRes?.items ?? []).map((p) => (
                <tr key={p.id} data-testid={`fx-provider-row-${p.provider_code}`}>
                  <td className="mono">{p.provider_code}</td>
                  <td>{p.display_name}</td>
                  <td>
                    <Badge variant={p.rate_type === 'executable_rate' ? 'success' : 'neutral'}>
                      {p.rate_type}
                    </Badge>
                  </td>
                  <td>
                    <Badge variant={p.lifecycle_state === 'active' ? 'danger' : 'warning'}>
                      {p.lifecycle_state}
                    </Badge>
                  </td>
                  <td>
                    <Badge variant={p.health_status === 'healthy' ? 'success' : 'danger'}>
                      {p.health_status}
                    </Badge>
                  </td>
                  <td className="mono">
                    {p.reference_freshness_ttl_seconds}s / {p.executable_quote_ttl_seconds}s
                  </td>
                  <td>
                    {p.is_synthetic_test_only ? (
                      <Badge variant="warning">TEST_ONLY</Badge>
                    ) : (
                      <Badge variant="neutral">EXTERNAL_GATED</Badge>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Section 2: Store FX Policy, Spread, Fee & Rounding Configuration */}
      <section className="card stack-md" aria-labelledby="fx-policy-heading">
        <div className="row" style={{ justifyContent: 'space-between' }}>
          <div className="row" style={{ gap: 8 }}>
            <Sliders size={18} aria-hidden="true" />
            <h2 id="fx-policy-heading" style={{ fontSize: '1.1rem', margin: 0 }}>
              Store FX Policy, Spread, Fees &amp; Rounding
            </h2>
          </div>
          <span data-testid="fx-policy-version-badge">
            <Badge variant="neutral">Policy v{policy?.policy_version ?? 1}</Badge>
          </span>
        </div>

        <form onSubmit={(e) => void handleSavePolicy(e)} className="stack-md">
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
              gap: 14,
            }}
          >
            <label className="stack-xs">
              <span className="field-label">Merchant Base Currency</span>
              <input
                type="text"
                className="input mono"
                value={baseCurrency}
                onChange={(e) => setBaseCurrency(e.target.value.toUpperCase())}
                data-testid="fx-base-currency-input"
              />
            </label>

            <label className="stack-xs">
              <span className="field-label">Allowed Display Currencies (CSV)</span>
              <input
                type="text"
                className="input mono"
                value={allowedDisplayCsv}
                onChange={(e) => setAllowedDisplayCsv(e.target.value)}
                data-testid="fx-allowed-display-currencies-input"
              />
            </label>

            <label className="stack-xs">
              <span className="field-label">Allowed Transaction Currencies (CSV)</span>
              <input
                type="text"
                className="input mono"
                value={allowedTransactionCsv}
                onChange={(e) => setAllowedTransactionCsv(e.target.value)}
                data-testid="fx-allowed-transaction-currencies-input"
              />
            </label>

            <label className="stack-xs">
              <span className="field-label">Rounding Policy</span>
              <select
                className="input"
                value={roundingMode}
                onChange={(e) => setRoundingMode(e.target.value as RoundingMode)}
                data-testid="fx-rounding-mode-select"
              >
                {SUPPORTED_ROUNDING_MODES.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
              </select>
            </label>

            <label className="stack-xs">
              <span className="field-label">FX Spread (bps, 100 = 1.00%)</span>
              <input
                type="number"
                min={0}
                max={5000}
                className="input mono"
                value={spreadBps}
                onChange={(e) => setSpreadBps(e.target.value)}
                data-testid="fx-spread-bps-input"
              />
            </label>

            <label className="stack-xs">
              <span className="field-label">Fixed Conversion Fee (minor units)</span>
              <input
                type="number"
                min={0}
                className="input mono"
                value={fixedFeeMinor}
                onChange={(e) => setFixedFeeMinor(e.target.value)}
                data-testid="fx-fixed-fee-minor-input"
              />
            </label>

            <label className="stack-xs">
              <span className="field-label">Fixed Fee Currency</span>
              <input
                type="text"
                className="input mono"
                value={fixedFeeCurrency}
                onChange={(e) => setFixedFeeCurrency(e.target.value.toUpperCase())}
                data-testid="fx-fixed-fee-currency-input"
              />
            </label>

            <label className="stack-xs">
              <span className="field-label">Proportional Fee (bps)</span>
              <input
                type="number"
                min={0}
                max={5000}
                className="input mono"
                value={proportionalFeeBps}
                onChange={(e) => setProportionalFeeBps(e.target.value)}
                data-testid="fx-proportional-fee-bps-input"
              />
            </label>

            <label className="stack-xs">
              <span className="field-label">Fee Recipient</span>
              <select
                className="input"
                value={feeRecipient}
                onChange={(e) => setFeeRecipient(e.target.value as FxFeeRecipient)}
                data-testid="fx-fee-recipient-select"
              >
                {FEE_RECIPIENTS.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
            </label>
          </div>

          <div className="row" style={{ gap: 20, flexWrap: 'wrap' }}>
            <label className="row" style={{ gap: 8, cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={displayEnabled}
                onChange={(e) => setDisplayEnabled(e.target.checked)}
                data-testid="fx-display-enabled-checkbox"
              />
              <span>Enable Indicative Display Currency Conversion</span>
            </label>

            <label className="row" style={{ gap: 8, cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={transactionEnabled}
                onChange={(e) => setTransactionEnabled(e.target.checked)}
                data-testid="fx-transaction-enabled-checkbox"
              />
              <span>Enable Transaction Currency Conversion (Requires Executable Quotes)</span>
            </label>

            <label className="row" style={{ gap: 8, cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={triangulationEnabled}
                onChange={(e) => setTriangulationEnabled(e.target.checked)}
                data-testid="fx-triangulation-enabled-checkbox"
              />
              <span>Allow Explicit 2-Leg Pivot Triangulation</span>
            </label>

            {triangulationEnabled && (
              <label className="row" style={{ gap: 6 }}>
                <span className="field-label">Pivot Currency:</span>
                <input
                  type="text"
                  className="input mono"
                  style={{ width: 90 }}
                  value={triangulationPivot}
                  onChange={(e) => setTriangulationPivot(e.target.value.toUpperCase())}
                  data-testid="fx-triangulation-pivot-input"
                />
              </label>
            )}
          </div>

          <div className="row" style={{ justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
            <div className="mono" style={{ fontSize: '0.82rem', color: 'var(--text-secondary)' }}>
              Zero-Float BigInt Preview: {calcPreviewText}
            </div>
            <button
              type="submit"
              className="btn btn-primary btn-sm"
              disabled={savingPolicy}
              data-testid="save-fx-policy-btn"
            >
              {savingPolicy ? 'Saving Policy...' : 'Save FX Policy (Step-Up MFA)'}
            </button>
          </div>
        </form>
      </section>

      {/* Section 3: Record TEST_ONLY Synthetic Rate Observation & Rate Table */}
      <section className="card stack-md" aria-labelledby="fx-rates-heading">
        <div className="row" style={{ justifyContent: 'space-between' }}>
          <div className="row" style={{ gap: 8 }}>
            <Coins size={18} aria-hidden="true" />
            <h2 id="fx-rates-heading" style={{ fontSize: '1.1rem', margin: 0 }}>
              Synthetic TEST_ONLY FX Rate Observations
            </h2>
          </div>
          <Badge variant="warning">0 Production Rates Seeded</Badge>
        </div>

        <form onSubmit={(e) => void handleRecordObservation(e)} className="stack-sm">
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))',
              gap: 10,
            }}
          >
            <label className="stack-xs">
              <span className="field-label">Base (1 Unit)</span>
              <input
                type="text"
                className="input mono"
                value={obsBaseCurrency}
                onChange={(e) => setObsBaseCurrency(e.target.value.toUpperCase())}
                data-testid="fx-obs-base-input"
              />
            </label>
            <label className="stack-xs">
              <span className="field-label">Quote Currency</span>
              <input
                type="text"
                className="input mono"
                value={obsQuoteCurrency}
                onChange={(e) => setObsQuoteCurrency(e.target.value.toUpperCase())}
                data-testid="fx-obs-quote-input"
              />
            </label>
            <label className="stack-xs">
              <span className="field-label">Exact Decimal Rate</span>
              <input
                type="text"
                className="input mono"
                value={obsRateStr}
                onChange={(e) => setObsRateStr(e.target.value)}
                data-testid="fx-obs-rate-input"
              />
            </label>
            <label className="stack-xs">
              <span className="field-label">Rate Type</span>
              <select
                className="input"
                value={obsRateType}
                onChange={(e) => setObsRateType(e.target.value as FxRateType)}
                data-testid="fx-obs-rate-type-select"
              >
                {RATE_TYPES.map((rt) => (
                  <option key={rt} value={rt}>
                    {rt}
                  </option>
                ))}
              </select>
            </label>
            <label className="stack-xs">
              <span className="field-label">Source Version</span>
              <input
                type="text"
                className="input mono"
                value={obsSourceVersion}
                onChange={(e) => setObsSourceVersion(e.target.value)}
                data-testid="fx-obs-source-version-input"
              />
            </label>
            <label className="stack-xs">
              <span className="field-label">TTL (Seconds)</span>
              <input
                type="number"
                min={1}
                className="input mono"
                value={obsTtlSeconds}
                onChange={(e) => setObsTtlSeconds(e.target.value)}
                data-testid="fx-obs-ttl-input"
              />
            </label>
          </div>

          <div className="row" style={{ justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
            <span style={{ fontSize: '0.82rem', color: 'var(--text-secondary)' }}>
              Directional representation:{' '}
              <strong className="mono">
                1 {obsBaseCurrency} = {obsRateStr} {obsQuoteCurrency}
              </strong>{' '}
              (Provenance: <code className="mono">TEST_ONLY</code>)
            </span>
            <button
              type="submit"
              className="btn btn-secondary btn-sm"
              disabled={savingObs}
              data-testid="record-fx-observation-btn"
            >
              <PlusCircle size={15} aria-hidden="true" />
              <span>{savingObs ? 'Recording...' : 'Record TEST_ONLY Rate'}</span>
            </button>
          </div>
        </form>

        <div className="table-wrap">
          <table className="data-table" data-testid="fx-observations-table">
            <thead>
              <tr>
                <th>Pair Direction</th>
                <th>Exact Rate</th>
                <th>Rate Type</th>
                <th>Source / Version</th>
                <th>Provenance</th>
                <th>Quoted At</th>
                <th>Expires At</th>
              </tr>
            </thead>
            <tbody>
              {observations.length === 0 ? (
                <tr>
                  <td colSpan={7} style={{ textAlign: 'center', color: 'var(--text-secondary)' }}>
                    No FX rate observations recorded yet (0 production rates seeded by default).
                  </td>
                </tr>
              ) : (
                observations.map((obs) => (
                  <tr
                    key={obs.id}
                    data-testid={`fx-observation-row-${obs.base_currency}-${obs.quote_currency}`}
                  >
                    <td className="mono">
                      1 {obs.base_currency} &rarr; {obs.quote_currency}
                    </td>
                    <td className="mono">{obs.rate_decimal_str}</td>
                    <td>
                      <Badge variant={obs.rate_type === 'executable_rate' ? 'success' : 'neutral'}>
                        {obs.rate_type}
                      </Badge>
                    </td>
                    <td className="mono">
                      {obs.provider_code} ({obs.source_version})
                    </td>
                    <td>
                      <Badge variant="warning">{obs.provenance_tag}</Badge>
                    </td>
                    <td className="mono">{obs.quoted_at}</td>
                    <td className="mono">{obs.expires_at}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Section 4: Zero-Float Calculator & FX Audit Log */}
      <section className="card stack-md" aria-labelledby="fx-audit-heading">
        <div className="row" style={{ justifyContent: 'space-between' }}>
          <div className="row" style={{ gap: 8 }}>
            <Clock size={18} aria-hidden="true" />
            <h2 id="fx-audit-heading" style={{ fontSize: '1.1rem', margin: 0 }}>
              FX Governance &amp; Conversion Audit Log
            </h2>
          </div>
          <div className="row" style={{ gap: 8 }}>
            <input
              type="number"
              className="input mono"
              style={{ width: 110 }}
              value={calcSourceMinor}
              onChange={(e) => setCalcSourceMinor(e.target.value)}
              aria-label="Calculator source minor units"
            />
            <input
              type="text"
              className="input mono"
              style={{ width: 70 }}
              value={calcSourceCurrency}
              onChange={(e) => setCalcSourceCurrency(e.target.value.toUpperCase())}
              aria-label="Calculator source currency"
            />
            <input
              type="text"
              className="input mono"
              style={{ width: 70 }}
              value={calcTargetCurrency}
              onChange={(e) => setCalcTargetCurrency(e.target.value.toUpperCase())}
              aria-label="Calculator target currency"
            />
            <input
              type="text"
              className="input mono"
              style={{ width: 100 }}
              value={calcRateStr}
              onChange={(e) => setCalcRateStr(e.target.value)}
              aria-label="Calculator exact rate"
            />
          </div>
        </div>

        <div className="table-wrap">
          <table className="data-table" data-testid="fx-audits-table">
            <thead>
              <tr>
                <th>Event Kind</th>
                <th>Outcome</th>
                <th>Pair</th>
                <th>Policy Version</th>
                <th>Reason Code</th>
                <th>Occurred At</th>
              </tr>
            </thead>
            <tbody>
              {audits.length === 0 ? (
                <tr>
                  <td colSpan={6} style={{ textAlign: 'center', color: 'var(--text-secondary)' }}>
                    No FX audit events recorded yet.
                  </td>
                </tr>
              ) : (
                audits.map((a) => (
                  <tr key={a.id} data-testid={`fx-audit-row-${a.event_kind}`}>
                    <td className="mono">{a.event_kind}</td>
                    <td>
                      <Badge variant={a.outcome === 'denied' ? 'danger' : 'success'}>
                        {a.outcome}
                      </Badge>
                    </td>
                    <td className="mono">
                      {a.base_currency && a.quote_currency
                        ? `${a.base_currency}/${a.quote_currency}`
                        : '—'}
                    </td>
                    <td className="mono">{a.policy_version ? `v${a.policy_version}` : '—'}</td>
                    <td className="mono">{a.reason_code ?? '—'}</td>
                    <td className="mono">{a.occurred_at}</td>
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
