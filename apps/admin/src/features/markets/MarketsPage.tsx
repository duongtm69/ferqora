import React, { useCallback, useEffect, useState } from 'react';
import { Globe2, ShieldAlert, ShieldCheck, Search, RefreshCw, Trash2 } from 'lucide-react';
import type {
  CountryReadinessState,
  MarketAccessAuditEntry,
  MarketAccessDecision,
  MerchantDefaultRegionPolicy,
  MerchantSalesRegionPolicy,
  PlatformReadinessSummary,
  ProductKind,
  ProductMarketRestriction,
} from '@ferqora/sdk';
import { useAuth } from '../auth/AuthContext';
import { useToast } from '../../components/ToastContext';
import { hasPermission } from '../../lib/permissions';
import { extractApiError } from '../../lib/sdk';
import { Badge, EmptyState, LoadingSkeleton, PageHeader } from '../../components/ui';

function readinessVariant(state: CountryReadinessState): 'success' | 'warning' | 'danger' | 'neutral' {
  if (state === 'supported') return 'success';
  if (state === 'conditional') return 'warning';
  if (state === 'blocked') return 'danger';
  return 'neutral';
}

function outcomeVariant(outcome: string): 'success' | 'warning' | 'danger' | 'neutral' {
  if (outcome === 'ALLOW') return 'success';
  if (outcome === 'CONDITIONAL' || outcome === 'REQUIRES_REVIEW') return 'warning';
  if (outcome === 'DENY') return 'danger';
  return 'neutral';
}

export const MarketsPage: React.FC = () => {
  const { client, user, ensureStepUp } = useAuth();
  const { pushToast } = useToast();
  const canManage = hasPermission(user?.permissions, 'store.manage');
  const canWriteCatalog = hasPermission(user?.permissions, 'catalog.write');

  const [loading, setLoading] = useState(true);
  const [readiness, setReadiness] = useState<PlatformReadinessSummary | null>(null);
  const [stateFilter, setStateFilter] = useState<string>('');
  const [countrySearch, setCountrySearch] = useState<string>('');

  const [policy, setPolicy] = useState<MerchantSalesRegionPolicy | null>(null);
  const [defaultPolicy, setDefaultPolicy] = useState<MerchantDefaultRegionPolicy>('allow_listed_only');
  const [allowedInput, setAllowedInput] = useState('');
  const [blockedInput, setBlockedInput] = useState('');
  const [subRulesInput, setSubRulesInput] = useState('');
  const [savingPolicy, setSavingPolicy] = useState(false);

  const [restrictions, setRestrictions] = useState<readonly ProductMarketRestriction[]>([]);
  const [restrProductId, setRestrProductId] = useState('');
  const [restrKind, setRestrKind] = useState<ProductKind>('physical');
  const [restrBlockedCountries, setRestrBlockedCountries] = useState('');
  const [restrAllowedCountries, setRestrAllowedCountries] = useState('');
  const [savingRestr, setSavingRestr] = useState(false);

  const [evalCountry, setEvalCountry] = useState('US');
  const [evalSubdivision, setEvalSubdivision] = useState('');
  const [evalKind, setEvalKind] = useState<ProductKind>('physical');
  const [evalResult, setEvalResult] = useState<MarketAccessDecision | null>(null);
  const [evaluating, setEvaluating] = useState(false);

  const [audits, setAudits] = useState<readonly MarketAccessAuditEntry[]>([]);

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [rd, polRes, restrRes, audRes] = await Promise.all([
        client.adminListPlatformCountryReadiness({
          state: (stateFilter || undefined) as CountryReadinessState | undefined,
          search: countrySearch.trim() || undefined,
        }),
        client.adminGetMerchantMarketPolicy(),
        client.adminListProductMarketRestrictions().catch(() => ({ items: [] })),
        client.adminListMarketAccessAudits({ limit: 30 }).catch(() => ({ items: [] })),
      ]);
      setReadiness(rd);
      setPolicy(polRes.policy);
      if (polRes.policy) {
        setDefaultPolicy(polRes.policy.default_policy);
        setAllowedInput(polRes.policy.allowed_countries.join(', '));
        setBlockedInput(polRes.policy.blocked_countries.join(', '));
        setSubRulesInput(
          polRes.policy.subdivision_restrictions
            .map((r) => `${r.subdivision_code}:${r.action}`)
            .join(', ')
        );
      }
      setRestrictions(restrRes.items);
      setAudits(audRes.items);
    } catch (err) {
      pushToast(`Failed to load market access data: ${extractApiError(err).message}`, 'danger');
    } finally {
      setLoading(false);
    }
  }, [client, countrySearch, pushToast, stateFilter]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleSavePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canManage) return;
    const stepUpOk = await ensureStepUp('Update merchant sales-region market access policy');
    if (!stepUpOk) return;

    const parseCsv = (raw: string) =>
      raw
        .split(',')
        .map((s) => s.trim().toUpperCase())
        .filter(Boolean);

    const parsedSubRules = subRulesInput
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
      .map((pair) => {
        const [subCode, act] = pair.split(':').map((p) => p.trim());
        return {
          subdivision_code: (subCode ?? '').toUpperCase(),
          action: (act?.toLowerCase() === 'allow' ? 'allow' : 'block') as 'allow' | 'block',
        };
      });

    setSavingPolicy(true);
    try {
      const updated = await client.adminUpsertMerchantMarketPolicy(
        {
          default_policy: defaultPolicy,
          allowed_countries: parseCsv(allowedInput),
          blocked_countries: parseCsv(blockedInput),
          subdivision_restrictions: parsedSubRules,
        },
        'true'
      );
      setPolicy(updated);
      pushToast(`Merchant sales-region policy saved (v${updated.policy_version})`, 'success');
      await loadAll();
    } catch (err) {
      pushToast(`Policy update rejected: ${extractApiError(err).message}`, 'danger');
    } finally {
      setSavingPolicy(false);
    }
  };

  const handleSaveRestriction = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canWriteCatalog || !restrProductId.trim()) return;
    const parseCsv = (raw: string) =>
      raw
        .split(',')
        .map((s) => s.trim().toUpperCase())
        .filter(Boolean);
    setSavingRestr(true);
    try {
      await client.adminUpsertProductMarketRestriction({
        product_id: restrProductId.trim(),
        product_kind: restrKind,
        allowed_countries: parseCsv(restrAllowedCountries),
        blocked_countries: parseCsv(restrBlockedCountries),
        active: true,
      });
      pushToast('Product market restriction saved', 'success');
      setRestrProductId('');
      setRestrBlockedCountries('');
      setRestrAllowedCountries('');
      await loadAll();
    } catch (err) {
      pushToast(`Failed to save restriction: ${extractApiError(err).message}`, 'danger');
    } finally {
      setSavingRestr(false);
    }
  };

  const handleDeleteRestriction = async (id: string) => {
    try {
      await client.adminDeleteProductMarketRestriction(id);
      pushToast('Product restriction removed', 'success');
      await loadAll();
    } catch (err) {
      pushToast(`Delete failed: ${extractApiError(err).message}`, 'danger');
    }
  };

  const handleEvaluate = async (e: React.FormEvent) => {
    e.preventDefault();
    setEvaluating(true);
    try {
      const dec = await client.adminEvaluateMarketAccess({
        country_code: evalCountry.trim().toUpperCase(),
        subdivision_code: evalSubdivision.trim() || null,
        product_kind: evalKind,
      });
      setEvalResult(dec);
    } catch (err) {
      pushToast(`Evaluation failed: ${extractApiError(err).message}`, 'danger');
    } finally {
      setEvaluating(false);
    }
  };

  return (
    <div className="stack-lg" data-testid="markets-page">
      <PageHeader
        title="Markets & Regional Access"
        subtitle="Platform country readiness (A6-B), merchant sales-region rules, product restrictions, and central policy audit trail."
        actions={
          <button type="button" className="btn btn-secondary" onClick={() => void loadAll()} disabled={loading}>
            <RefreshCw size={15} aria-hidden="true" />
            Refresh
          </button>
        }
      />

      {/* Governance Separation Banner */}
      <div className="card" role="region" aria-label="Platform readiness governance boundary" data-testid="platform-readiness-banner">
        <div className="row" style={{ gap: 10, alignItems: 'flex-start' }}>
          <ShieldAlert size={20} color="var(--status-warning-solid)" aria-hidden="true" style={{ flexShrink: 0, marginTop: 2 }} />
          <div className="stack-xs">
            <strong>Platform Country Readiness vs. Merchant Sales Regions</strong>
            <p style={{ color: 'var(--text-secondary)', fontSize: '0.875rem', margin: 0 }}>
              FERQORA platform country readiness (<code>A6-B</code>) is strictly separate from your merchant sales-region allowlist.
              Merchant allowlists can NEVER override a platform <code>BLOCKED</code> or hard-blocked jurisdiction, and store admins
              cannot activate platform <code>SUPPORTED</code> status without all 7 readiness gates and owner authorization.
            </p>
            {readiness ? (
              <div className="row" style={{ gap: 8, flexWrap: 'wrap', marginTop: 6 }} data-testid="platform-readiness-summary">
                <Badge variant="neutral">Total ISO 3166-1: {readiness.total_countries}</Badge>
                <Badge variant="success">SUPPORTED: {readiness.supported_count}</Badge>
                <Badge variant="warning">CONDITIONAL: {readiness.conditional_count}</Badge>
                <Badge variant="neutral">PENDING_REVIEW: {readiness.pending_review_count}</Badge>
                <Badge variant="danger">BLOCKED: {readiness.blocked_count}</Badge>
              </div>
            ) : null}
          </div>
        </div>
      </div>

      {loading && !readiness ? (
        <LoadingSkeleton rows={6} />
      ) : (
        <div className="grid-2" style={{ gap: 20, alignItems: 'start' }}>
          {/* Merchant Sales-Region Configuration */}
          <form className="card stack-md" onSubmit={(e) => void handleSavePolicy(e)} data-testid="merchant-policy-form">
            <div className="row" style={{ justifyContent: 'space-between' }}>
              <h2 style={{ fontSize: '1.05rem', margin: 0 }}>Merchant Sales Regions</h2>
              <Badge variant="neutral">{policy ? `Policy v${policy.policy_version}` : 'Unconfigured'}</Badge>
            </div>

            <div className="field">
              <label htmlFor="mkt-default-policy">Default Region Policy</label>
              <select
                id="mkt-default-policy"
                className="input"
                value={defaultPolicy}
                onChange={(e) => setDefaultPolicy(e.target.value as MerchantDefaultRegionPolicy)}
                disabled={!canManage}
              >
                <option value="allow_listed_only">Allow listed countries only</option>
                <option value="allow_platform_permitted">Allow all platform-permitted except blocked</option>
                <option value="deny_all">Deny all destinations</option>
              </select>
            </div>

            <div className="field">
              <label htmlFor="mkt-allowed">Allowed Countries (ISO-2, comma-separated)</label>
              <input
                id="mkt-allowed"
                className="input mono"
                placeholder="US, CA, GB, DE, JP, VN"
                value={allowedInput}
                onChange={(e) => setAllowedInput(e.target.value)}
                disabled={!canManage}
              />
            </div>

            <div className="field">
              <label htmlFor="mkt-blocked">Explicitly Blocked Countries (ISO-2, comma-separated)</label>
              <input
                id="mkt-blocked"
                className="input mono"
                placeholder="e.g. FR"
                value={blockedInput}
                onChange={(e) => setBlockedInput(e.target.value)}
                disabled={!canManage}
              />
            </div>

            <div className="field">
              <label htmlFor="mkt-sub-rules">Subdivision Rules (ISO 3166-2, e.g. US-AK:block, CA-QC:allow)</label>
              <input
                id="mkt-sub-rules"
                className="input mono"
                placeholder="US-AK:block, US-HI:block"
                value={subRulesInput}
                onChange={(e) => setSubRulesInput(e.target.value)}
                disabled={!canManage}
              />
            </div>

            <button
              type="submit"
              className="btn btn-primary"
              disabled={!canManage || savingPolicy}
              data-testid="save-merchant-policy-btn"
            >
              <ShieldCheck size={15} aria-hidden="true" />
              {savingPolicy ? 'Saving...' : 'Save Sales-Region Policy (Step-Up MFA)'}
            </button>
          </form>

          {/* Policy Decision Explainer */}
          <div className="card stack-md" data-testid="market-explainer-panel">
            <h2 style={{ fontSize: '1.05rem', margin: 0 }}>Policy Decision Explainer</h2>
            <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', margin: 0 }}>
              Evaluates the live 7-level server-side precedence engine (Platform Hard Block → Platform Readiness → Mandatory Restrictions → Merchant Block → Product Restriction → Merchant Allowlist → Conditions).
            </p>
            <form className="stack-sm" onSubmit={(e) => void handleEvaluate(e)}>
              <div className="grid-2" style={{ gap: 10 }}>
                <div className="field">
                  <label htmlFor="eval-country">Country (ISO-2)</label>
                  <input
                    id="eval-country"
                    className="input mono"
                    maxLength={2}
                    value={evalCountry}
                    onChange={(e) => setEvalCountry(e.target.value.toUpperCase())}
                    required
                  />
                </div>
                <div className="field">
                  <label htmlFor="eval-sub">Subdivision (Optional ISO 3166-2)</label>
                  <input
                    id="eval-sub"
                    className="input mono"
                    placeholder="US-CA or VN-SG"
                    value={evalSubdivision}
                    onChange={(e) => setEvalSubdivision(e.target.value.toUpperCase())}
                  />
                </div>
              </div>
              <div className="field">
                <label htmlFor="eval-kind">Product Kind</label>
                <select
                  id="eval-kind"
                  className="input"
                  value={evalKind}
                  onChange={(e) => setEvalKind(e.target.value as ProductKind)}
                >
                  <option value="physical">Physical Goods</option>
                  <option value="digital">Digital Goods</option>
                  <option value="service">Service</option>
                </select>
              </div>
              <button type="submit" className="btn btn-secondary" disabled={evaluating} data-testid="evaluate-market-btn">
                <Globe2 size={15} aria-hidden="true" />
                {evaluating ? 'Evaluating...' : 'Explain Market-Access Decision'}
              </button>
            </form>

            {evalResult ? (
              <div className="card stack-xs" style={{ background: 'var(--bg-subtle)' }} data-testid="market-eval-result">
                <div className="row" style={{ justifyContent: 'space-between' }}>
                  <strong>Outcome</strong>
                  <Badge variant={outcomeVariant(evalResult.outcome)}>{evalResult.outcome}</Badge>
                </div>
                <div style={{ fontSize: '0.82rem' }} className="mono">
                  <div>Decision: {evalResult.decision_code}</div>
                  <div>Reason: {evalResult.reason_code}</div>
                  <div>Source: {evalResult.policy_source}</div>
                  <div>Policy Version: {evalResult.policy_version}</div>
                  <div>Trace: {evalResult.trace_id}</div>
                </div>
                <p style={{ fontSize: '0.85rem', margin: '4px 0 0', color: 'var(--text-secondary)' }}>
                  Customer-safe message: {evalResult.customer_safe_message}
                </p>
              </div>
            ) : null}
          </div>
        </div>
      )}

      {/* Product/Variant Regional Restrictions */}
      <div className="card stack-md" data-testid="product-restrictions-panel">
        <h2 style={{ fontSize: '1.05rem', margin: 0 }}>Product & Variant Regional Restrictions</h2>
        {canWriteCatalog ? (
          <form className="grid-2" style={{ gap: 10, alignItems: 'end' }} onSubmit={(e) => void handleSaveRestriction(e)}>
            <div className="field">
              <label htmlFor="restr-prod">Product UUID</label>
              <input
                id="restr-prod"
                className="input mono"
                placeholder="UUID"
                value={restrProductId}
                onChange={(e) => setRestrProductId(e.target.value)}
                required
              />
            </div>
            <div className="field">
              <label htmlFor="restr-kind">Goods Type</label>
              <select id="restr-kind" className="input" value={restrKind} onChange={(e) => setRestrKind(e.target.value as ProductKind)}>
                <option value="physical">Physical</option>
                <option value="digital">Digital</option>
                <option value="service">Service</option>
              </select>
            </div>
            <div className="field">
              <label htmlFor="restr-allowed">Allowed Countries (optional CSV)</label>
              <input id="restr-allowed" className="input mono" value={restrAllowedCountries} onChange={(e) => setRestrAllowedCountries(e.target.value)} placeholder="US, CA" />
            </div>
            <div className="field">
              <label htmlFor="restr-blocked">Blocked Countries (optional CSV)</label>
              <input id="restr-blocked" className="input mono" value={restrBlockedCountries} onChange={(e) => setRestrBlockedCountries(e.target.value)} placeholder="DE, FR" />
            </div>
            <div>
              <button type="submit" className="btn btn-secondary" disabled={savingRestr}>
                {savingRestr ? 'Saving...' : 'Save Product Restriction'}
              </button>
            </div>
          </form>
        ) : null}

        {restrictions.length === 0 ? (
          <EmptyState title="No product-level regional restrictions" description="All products inherit your merchant sales-region policy and platform readiness rules." />
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Product</th>
                  <th>Kind</th>
                  <th>Allowed</th>
                  <th>Blocked</th>
                  <th>Version</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {restrictions.map((r) => (
                  <tr key={r.id}>
                    <td className="mono">{r.product_id.slice(0, 8)}…</td>
                    <td>{r.product_kind}</td>
                    <td className="mono">{r.allowed_countries.join(', ') || '—'}</td>
                    <td className="mono">{r.blocked_countries.join(', ') || '—'}</td>
                    <td className="mono">v{r.policy_version}</td>
                    <td>
                      {canWriteCatalog ? (
                        <button type="button" className="btn btn-ghost btn-sm" onClick={() => void handleDeleteRestriction(r.id)} aria-label="Remove restriction">
                          <Trash2 size={14} />
                        </button>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Platform Country Readiness Table */}
      <div className="card stack-md" data-testid="platform-readiness-table">
        <div className="row" style={{ justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
          <h2 style={{ fontSize: '1.05rem', margin: 0 }}>FERQORA Platform Country Readiness (Read-Only)</h2>
          <div className="row" style={{ gap: 8 }}>
            <div style={{ position: 'relative' }}>
              <Search size={14} style={{ position: 'absolute', left: 10, top: 11, color: 'var(--text-secondary)' }} aria-hidden="true" />
              <input
                className="input"
                style={{ paddingLeft: 30, width: 210 }}
                placeholder="Search country or ISO..."
                value={countrySearch}
                onChange={(e) => setCountrySearch(e.target.value)}
                aria-label="Search countries"
              />
            </div>
            <select
              className="input"
              value={stateFilter}
              onChange={(e) => setStateFilter(e.target.value)}
              aria-label="Filter readiness state"
            >
              <option value="">All States</option>
              <option value="supported">SUPPORTED</option>
              <option value="conditional">CONDITIONAL</option>
              <option value="pending_review">PENDING_REVIEW</option>
              <option value="blocked">BLOCKED</option>
            </select>
          </div>
        </div>

        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>ISO-2 / ISO-3</th>
                <th>Name</th>
                <th>Entity Type</th>
                <th>Readiness</th>
                <th>Policy Source / Version</th>
              </tr>
            </thead>
            <tbody>
              {(readiness?.items ?? []).slice(0, 25).map((item) => (
                <tr key={item.country_code}>
                  <td className="mono">
                    <strong>{item.country_code}</strong> / {item.alpha3} ({item.numeric_code})
                  </td>
                  <td>{item.official_name_en}</td>
                  <td>{item.entity_type}</td>
                  <td>
                    <Badge variant={readinessVariant(item.readiness_state)}>
                      {item.readiness_state.toUpperCase()}
                    </Badge>
                  </td>
                  <td className="mono">
                    {item.policy_source} (v{item.policy_version})
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Data-Minimized Audit History */}
      <div className="card stack-md" data-testid="market-audits-table">
        <h2 style={{ fontSize: '1.05rem', margin: 0 }}>Market-Access Policy Audit History (Data-Minimized)</h2>
        {audits.length === 0 ? (
          <EmptyState title="No market-access audit entries yet" description="Evaluations, checkout checks, and configuration mutations appear here without storing customer PII." />
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Event</th>
                  <th>Region</th>
                  <th>Outcome</th>
                  <th>Decision / Reason</th>
                  <th>Policy Version</th>
                  <th>Time</th>
                </tr>
              </thead>
              <tbody>
                {audits.map((a) => (
                  <tr key={a.id}>
                    <td className="mono">{a.event_kind}</td>
                    <td className="mono">
                      {a.country_code ?? '—'}
                      {a.subdivision_code ? ` (${a.subdivision_code})` : ''}
                    </td>
                    <td>
                      <Badge variant={outcomeVariant(a.outcome)}>{a.outcome}</Badge>
                    </td>
                    <td className="mono">
                      {a.decision_code} / {a.reason_code}
                    </td>
                    <td className="mono">{a.policy_version}</td>
                    <td>{new Date(a.decided_at).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
