import React, { useCallback, useEffect, useState } from 'react';
import { AlertTriangle, Calculator, Plus } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { useToast } from '../../components/ToastContext';
import { createIdempotencyKey, extractApiError, type FormattedApiError } from '../../lib/sdk';
import { parseMoneyToMinor } from '../../lib/money';
import {
  Badge,
  ErrorBanner,
  LoadingSkeleton,
  Modal,
  PageHeader,
  ResponsiveTable,
  StatusBadge,
} from '../../components/ui';

interface TaxZoneRow {
  readonly id: string;
  readonly name: string;
  readonly country_code: string;
  readonly region_code?: string | null;
  readonly active: boolean;
}

interface TaxRuleRow {
  readonly id: string;
  readonly tax_zone_id: string;
  readonly name: string;
  readonly tax_class: string;
  readonly rate_bps: number;
  readonly compound: boolean;
  readonly active: boolean;
}

export const TaxPage: React.FC = () => {
  const { client, user } = useAuth();
  const { pushToast } = useToast();
  const currency = user?.store_currency ?? 'USD';

  const [zones, setZones] = useState<readonly TaxZoneRow[]>([]);
  const [rules, setRules] = useState<readonly TaxRuleRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<FormattedApiError | null>(null);

  const [zoneOpen, setZoneOpen] = useState(false);
  const [zoneName, setZoneName] = useState('');
  const [zoneCountry, setZoneCountry] = useState('US');
  const [zoneRegion, setZoneRegion] = useState('');

  const [ruleOpen, setRuleOpen] = useState(false);
  const [ruleZoneId, setRuleZoneId] = useState('');
  const [ruleName, setRuleName] = useState('');
  const [ruleClass, setRuleClass] = useState('standard');
  const [ruleRatePct, setRuleRatePct] = useState('8.875');
  const [ruleCompound, setRuleCompound] = useState(false);

  const [prevCountry, setPrevCountry] = useState('US');
  const [prevRegion, setPrevRegion] = useState('');
  const [prevAmt, setPrevAmt] = useState('100.00');
  const [prevResult, setPrevResult] = useState<Record<string, unknown> | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [zRes, rRes] = await Promise.all([
        client.adminListTaxZones(),
        client.adminListTaxRules(),
      ]);
      const zList = (zRes.items as TaxZoneRow[] | undefined) ?? [];
      setZones(zList);
      setRules((rRes.items as TaxRuleRow[] | undefined) ?? []);
      if (zList[0]) setRuleZoneId((prev) => prev || zList[0].id);
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void load();
  }, [load]);

  const onCreateZone = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await client.adminCreateTaxZone(
        {
          name: zoneName.trim(),
          country_code: zoneCountry.trim().toUpperCase(),
          region_code: zoneRegion.trim().toUpperCase() || null,
          priority: 10,
          active: true,
        },
        createIdempotencyKey('tz')
      );
      setZoneOpen(false);
      setZoneName('');
      pushToast('Tax zone created.', 'success');
      await load();
    } catch (err) {
      setError(extractApiError(err));
    }
  };

  const onCreateRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ruleZoneId) return;
    setError(null);
    const pct = Number.parseFloat(ruleRatePct);
    if (Number.isNaN(pct) || pct < 0 || pct > 100) {
      setError(extractApiError(new Error('Tax rate percentage must be between 0 and 100')));
      return;
    }
    try {
      await client.adminCreateTaxRule(
        {
          tax_zone_id: ruleZoneId,
          name: ruleName.trim(),
          tax_class: ruleClass,
          rate_bps: Math.round(pct * 100),
          tax_target: 'merchandise',
          priority: 10,
          calculation_order: ruleCompound ? 2 : 1,
          compound: ruleCompound,
          active: true,
        },
        createIdempotencyKey('tr')
      );
      setRuleOpen(false);
      setRuleName('');
      pushToast('Tax rule created.', 'success');
      await load();
    } catch (err) {
      setError(extractApiError(err));
    }
  };

  const onPreview = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const minor = parseMoneyToMinor(prevAmt, currency);
    if (minor === null) return;
    try {
      const res = await client.adminPreviewTax({
        currency,
        destination_country: prevCountry.trim().toUpperCase(),
        destination_region: prevRegion.trim().toUpperCase() || null,
        store_tax_inclusive: false,
        lines: [{ line_key: 'preview-1', tax_class: 'standard', amount_minor: minor }],
      });
      setPrevResult(res);
    } catch (err) {
      setError(extractApiError(err));
    }
  };

  return (
    <div className="stack-lg">
      <PageHeader
        title="Tax Zones & Rules"
        subtitle="Configure jurisdiction tax zones, statutory rates in basis points, compound rules, and live tax preview."
        actions={
          <div className="row">
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => setRuleOpen(true)}
              disabled={zones.length === 0}
            >
              <Plus size={14} aria-hidden="true" />
              New Tax Rule
            </button>
            <button type="button" className="btn btn-primary btn-sm" onClick={() => setZoneOpen(true)}>
              <Plus size={14} aria-hidden="true" />
              New Tax Zone
            </button>
          </div>
        }
      />

      <div className="banner banner-warning" role="note">
        <div className="row" style={{ alignItems: 'flex-start' }}>
          <AlertTriangle size={18} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
          <div>
            <strong>Statutory Tax Compliance Notice:</strong> Tax rates and rules configured in
            FERQORA are merchant-managed and are <strong>not legally certified</strong>. Consult a
            qualified tax professional or CPA for statutory filing obligations in each jurisdiction.
          </div>
        </div>
      </div>

      <ErrorBanner error={error} onRetry={() => void load()} />

      {loading ? (
        <LoadingSkeleton rows={5} />
      ) : (
        <div className="grid-main-aside">
          <div className="stack-md">
            <div className="card">
              <h2 className="card-title" style={{ marginBottom: 12 }}>
                Tax Zones ({zones.length})
              </h2>
              <ResponsiveTable
                rows={zones}
                rowKey={(z) => z.id}
                emptyTitle="No tax zones configured"
                emptyDescription="Unconfigured jurisdictions fail closed at checkout rather than silently charging 0% tax."
                columns={[
                  { key: 'name', header: 'Zone', render: (z) => <strong>{z.name}</strong> },
                  {
                    key: 'jur',
                    header: 'Jurisdiction',
                    render: (z) => (
                      <span className="mono">
                        {z.country_code}
                        {z.region_code ? `-${z.region_code}` : ''}
                      </span>
                    ),
                  },
                  {
                    key: 'status',
                    header: 'Status',
                    render: (z) => <StatusBadge status={z.active ? 'active' : 'disabled'} />,
                  },
                ]}
              />
            </div>

            <div className="card">
              <h2 className="card-title" style={{ marginBottom: 12 }}>
                Tax Rules ({rules.length})
              </h2>
              <ResponsiveTable
                rows={rules}
                rowKey={(r) => r.id}
                emptyTitle="No tax rules configured"
                emptyDescription="Attach rules to a tax zone to compute VAT, GST, or sales tax."
                columns={[
                  { key: 'name', header: 'Rule', render: (r) => <strong>{r.name}</strong> },
                  { key: 'cls', header: 'Class', render: (r) => <Badge variant="neutral">{r.tax_class}</Badge> },
                  {
                    key: 'rate',
                    header: 'Rate',
                    align: 'right',
                    render: (r) => <span className="num">{(r.rate_bps / 100).toFixed(2)}% ({r.rate_bps} bps)</span>,
                  },
                  {
                    key: 'comp',
                    header: 'Compound',
                    render: (r) => (r.compound ? <Badge variant="warning">Compound</Badge> : 'Simple'),
                  },
                ]}
              />
            </div>
          </div>

          <aside className="card stack-md">
            <h2 className="card-title">Live Backend Tax Preview</h2>
            <form className="stack-sm" onSubmit={onPreview}>
              <div className="grid-2">
                <div className="field">
                  <label className="field-label" htmlFor="tp-cc">
                    Country
                  </label>
                  <input
                    id="tp-cc"
                    className="input mono"
                    maxLength={2}
                    value={prevCountry}
                    onChange={(e) => setPrevCountry(e.target.value)}
                    required
                  />
                </div>
                <div className="field">
                  <label className="field-label" htmlFor="tp-reg">
                    Region
                  </label>
                  <input
                    id="tp-reg"
                    className="input mono"
                    value={prevRegion}
                    onChange={(e) => setPrevRegion(e.target.value)}
                    placeholder="NY"
                  />
                </div>
              </div>
              <div className="field">
                <label className="field-label" htmlFor="tp-amt">
                  Taxable Amount ({currency})
                </label>
                <input
                  id="tp-amt"
                  className="input mono"
                  value={prevAmt}
                  onChange={(e) => setPrevAmt(e.target.value)}
                  required
                />
              </div>
              <button type="submit" className="btn btn-secondary btn-sm">
                <Calculator size={14} aria-hidden="true" />
                Run Tax Preview
              </button>
            </form>
            {prevResult && (
              <pre
                className="mono"
                style={{
                  background: 'var(--bg-canvas)',
                  padding: 12,
                  borderRadius: 'var(--radius-sm)',
                  fontSize: '0.78rem',
                  overflowX: 'auto',
                }}
              >
                {JSON.stringify(prevResult, null, 2)}
              </pre>
            )}
          </aside>
        </div>
      )}

      <Modal open={zoneOpen} title="Create Tax Zone" onClose={() => setZoneOpen(false)}>
        <form className="stack-md" onSubmit={onCreateZone}>
          <div className="field">
            <label className="field-label" htmlFor="tz-name">
              Zone Name
            </label>
            <input
              id="tz-name"
              className="input"
              value={zoneName}
              onChange={(e) => setZoneName(e.target.value)}
              placeholder="US New York"
              required
            />
          </div>
          <div className="grid-2">
            <div className="field">
              <label className="field-label" htmlFor="tz-cc">
                Country (ISO-2)
              </label>
              <input
                id="tz-cc"
                className="input mono"
                maxLength={2}
                value={zoneCountry}
                onChange={(e) => setZoneCountry(e.target.value)}
                required
              />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="tz-reg">
                Region (optional)
              </label>
              <input
                id="tz-reg"
                className="input mono"
                value={zoneRegion}
                onChange={(e) => setZoneRegion(e.target.value)}
                placeholder="NY"
              />
            </div>
          </div>
          <div className="row" style={{ justifyContent: 'flex-end' }}>
            <button type="button" className="btn btn-secondary" onClick={() => setZoneOpen(false)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary">
              Create Tax Zone
            </button>
          </div>
        </form>
      </Modal>

      <Modal open={ruleOpen} title="Create Tax Rule" onClose={() => setRuleOpen(false)}>
        <form className="stack-md" onSubmit={onCreateRule}>
          <div className="field">
            <label className="field-label" htmlFor="tr-zone">
              Tax Zone
            </label>
            <select
              id="tr-zone"
              className="select"
              value={ruleZoneId}
              onChange={(e) => setRuleZoneId(e.target.value)}
              required
            >
              {zones.map((z) => (
                <option key={z.id} value={z.id}>
                  {z.name} ({z.country_code})
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label className="field-label" htmlFor="tr-name">
              Rule Name
            </label>
            <input
              id="tr-name"
              className="input"
              value={ruleName}
              onChange={(e) => setRuleName(e.target.value)}
              placeholder="NY State Sales Tax"
              required
            />
          </div>
          <div className="grid-2">
            <div className="field">
              <label className="field-label" htmlFor="tr-cls">
                Tax Class
              </label>
              <select
                id="tr-cls"
                className="select"
                value={ruleClass}
                onChange={(e) => setRuleClass(e.target.value)}
              >
                <option value="standard">Standard</option>
                <option value="reduced">Reduced</option>
                <option value="zero">Zero</option>
                <option value="exempt">Exempt</option>
              </select>
            </div>
            <div className="field">
              <label className="field-label" htmlFor="tr-pct">
                Rate (%)
              </label>
              <input
                id="tr-pct"
                className="input mono"
                value={ruleRatePct}
                onChange={(e) => setRuleRatePct(e.target.value)}
                required
              />
            </div>
          </div>
          <label className="row">
            <input
              type="checkbox"
              checked={ruleCompound}
              onChange={(e) => setRuleCompound(e.target.checked)}
            />
            <span>Compound tax (applied on top of prior tax layers)</span>
          </label>
          <div className="row" style={{ justifyContent: 'flex-end' }}>
            <button type="button" className="btn btn-secondary" onClick={() => setRuleOpen(false)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary">
              Create Tax Rule
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
};
