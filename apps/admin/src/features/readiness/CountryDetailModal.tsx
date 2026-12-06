import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Lock, ShieldAlert } from 'lucide-react';
import type {
  AdminReadinessCountryDetailResponse,
  FerqoraClient,
} from '@ferqora/sdk';
import { extractApiError, type FormattedApiError } from '../../lib/sdk';
import { Badge, ErrorBanner, LoadingSkeleton, Modal } from '../../components/ui';
import {
  domainLabelById,
  formatDateOnly,
  formatUtcTimestamp,
  ReadinessStatusBadge,
} from './readinessMeta';

export interface CountryDetailModalProps {
  readonly open: boolean;
  readonly countryCode: string | null;
  readonly scope: 'platform_country' | 'store_market';
  readonly authorizedStoreLabel?: string | null;
  readonly client: FerqoraClient;
  readonly onClose: () => void;
}

export const CountryDetailModal: React.FC<CountryDetailModalProps> = ({
  open,
  countryCode,
  scope,
  authorizedStoreLabel,
  client,
  onClose,
}) => {
  const [data, setData] = useState<AdminReadinessCountryDetailResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<FormattedApiError | null>(null);
  const detailReqSeq = useRef(0);

  const loadDetail = useCallback(async () => {
    const reqId = ++detailReqSeq.current;
    if (!open || !countryCode) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    setData(null);
    try {
      const res = await client.adminGetReadinessCountry(countryCode, { scope });
      if (reqId !== detailReqSeq.current) return;
      setData(res);
    } catch (err) {
      if (reqId !== detailReqSeq.current) return;
      setError(extractApiError(err));
    } finally {
      if (reqId === detailReqSeq.current) setLoading(false);
    }
  }, [client, countryCode, open, scope]);

  useEffect(() => {
    if (open && countryCode) {
      void loadDetail();
    } else {
      detailReqSeq.current += 1;
      setLoading(false);
      setData(null);
      setError(null);
    }
  }, [loadDetail, open, countryCode]);

  const title = countryCode
    ? `Country Readiness Detail — ${countryCode}${data ? ` (${data.country.official_name_en})` : ''}`
    : 'Country Readiness Detail';

  return (
    <Modal open={open} title={title} onClose={onClose} size="lg">
      <div className="stack-md" data-testid="country-detail-modal">
        <div className="banner banner-info" role="status">
          <div className="row" style={{ gap: 8 }}>
            <Lock size={16} aria-hidden="true" />
            <span>
              <strong>Read-Only Diagnostic View:</strong> Viewing country readiness never activates
              or promotes a country for commercial checkout (<code className="mono">A6-B</code>{' '}
              written owner authorization and all 7 verified gates required).
            </span>
          </div>
          <Badge variant="neutral">
            {scope === 'store_market'
              ? `StoreMarket (${authorizedStoreLabel ?? 'Current Store'})`
              : 'PlatformCountry'}
          </Badge>
        </div>

        {loading && <LoadingSkeleton rows={5} />}
        {error && <ErrorBanner error={error} onRetry={() => void loadDetail()} />}

        {!loading && !error && data && (
          <>
            {/* Registry Metadata & Overall Status */}
            <div className="card stack-sm" data-testid="country-detail-summary">
              <div className="row-between">
                <div className="row" style={{ gap: 8 }}>
                  <ReadinessStatusBadge status={data.evaluation.overall_status} />
                  {data.country.hard_blocked && (
                    <Badge variant="danger">
                      <ShieldAlert size={12} aria-hidden="true" />
                      PLATFORM HARD BLOCK
                    </Badge>
                  )}
                  <Badge variant="neutral">
                    Stored Ledger: <span className="mono">{data.country.stored_readiness_state}</span>
                  </Badge>
                  <Badge
                    variant={data.evaluation.commercial_authorization_granted ? 'success' : 'danger'}
                  >
                    Commercial Auth:{' '}
                    {data.evaluation.commercial_authorization_granted ? 'GRANTED' : 'NOT_GRANTED'}
                  </Badge>
                </div>
                <span className="mono" style={{ fontSize: '0.76rem', color: 'var(--text-secondary)' }}>
                  Evaluated: {formatUtcTimestamp(data.evaluated_at)}
                </span>
              </div>

              <div className="readiness-meta-grid">
                <div>
                  <span className="kpi-label">ISO Codes</span>
                  <div className="mono">
                    {data.country.country_code} / {data.country.alpha3 ?? '—'} (
                    {data.country.numeric_code ?? '—'})
                  </div>
                </div>
                <div>
                  <span className="kpi-label">Entity &amp; Lifecycle</span>
                  <div className="mono">
                    {data.country.entity_type} &bull; {data.country.lifecycle_status}
                  </div>
                </div>
                <div>
                  <span className="kpi-label">Dataset Version</span>
                  <div className="mono">{data.country.dataset_version}</div>
                </div>
                <div>
                  <span className="kpi-label">Platform Ceiling</span>
                  <div>
                    {data.evaluation.platform_country_ceiling ? (
                      <ReadinessStatusBadge
                        status={data.evaluation.platform_country_ceiling}
                        compact
                      />
                    ) : (
                      <span className="mono">Primary PlatformCountry</span>
                    )}
                  </div>
                </div>
              </div>
            </div>

            {/* 11 Canonical Domains */}
            <div className="stack-sm" data-testid="country-detail-domains">
              <h3 style={{ fontSize: '0.98rem' }}>
                All 11 Readiness Domains ({data.evaluation.domains.length})
              </h3>
              {data.evaluation.domains.map((dom, idx) => {
                const domainId = `domain_${String(idx + 1).padStart(2, '0')}`;
                const matchedMeta = domainLabelById(
                  dom.evidence_refs[0]?.domain_id ?? dom.domain
                );
                return (
                  <details
                    key={dom.domain}
                    className="readiness-domain-detail"
                    open={dom.blockers.length > 0 && idx < 3}
                  >
                    <summary className="readiness-domain-summary">
                      <div className="row" style={{ gap: 8 }}>
                        <span className="mono" style={{ color: 'var(--text-secondary)' }}>
                          #{idx + 1}
                        </span>
                        <strong>{matchedMeta === dom.domain ? dom.domain : matchedMeta}</strong>
                        <span className="mono" style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                          ({dom.domain})
                        </span>
                      </div>
                      <div className="row" style={{ gap: 8 }}>
                        <span className="mono" style={{ fontSize: '0.76rem', color: 'var(--text-secondary)' }}>
                          {dom.blockers.length} blockers &bull; {dom.conditions.length} conditions &bull;{' '}
                          {dom.evidence_refs.length} evidence
                        </span>
                        <ReadinessStatusBadge status={dom.status} compact />
                      </div>
                    </summary>

                    <div className="readiness-domain-body stack-sm" data-domain-key={domainId}>
                      {/* Subchecks */}
                      {dom.subchecks.length > 0 && (
                        <div className="stack-sm">
                          <div className="kpi-label">Sub-Check Evaluations</div>
                          <ul className="readiness-list">
                            {dom.subchecks.map((sc) => (
                              <li key={sc.subcheck_id} className="readiness-list-item">
                                <div className="row-between">
                                  <span className="mono">{sc.subcheck_id}</span>
                                  <ReadinessStatusBadge status={sc.status} compact />
                                </div>
                                <div className="mono" style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                                  reason_code: {sc.reason_code}
                                  {sc.not_applicable_reason
                                    ? ` — allowlisted N/A: ${sc.not_applicable_reason}`
                                    : ''}
                                </div>
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}

                      {/* Blockers */}
                      {dom.blockers.length > 0 && (
                        <div className="stack-sm">
                          <div className="kpi-label">Machine-Readable Blockers</div>
                          <ul className="readiness-list">
                            {dom.blockers.map((b, bIdx) => (
                              <li key={`${b.code}-${bIdx}`} className="readiness-list-item">
                                <div className="row" style={{ gap: 6 }}>
                                  <Badge variant="danger">{b.code}</Badge>
                                  <Badge variant="neutral">{b.class}</Badge>
                                  {b.external_gate_id && (
                                    <Badge variant="warning">{b.external_gate_id}</Badge>
                                  )}
                                  {b.auth_id && <Badge variant="warning">{b.auth_id}</Badge>}
                                </div>
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}

                      {/* Conditions */}
                      {dom.conditions.length > 0 && (
                        <div className="stack-sm">
                          <div className="kpi-label">Server-Enforceable Conditions</div>
                          <ul className="readiness-list">
                            {dom.conditions.map((c, cIdx) => (
                              <li key={`${c.condition_code}-${cIdx}`} className="readiness-list-item mono">
                                {c.condition_code} ({c.predicate_key} = {c.required_value}; enforced by{' '}
                                {c.enforceable_by})
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}

                      {/* Evidence Refs */}
                      {dom.evidence_refs.length > 0 && (
                        <div className="stack-sm">
                          <div className="kpi-label">Referenced Evidence Records</div>
                          <ul className="readiness-list">
                            {dom.evidence_refs.map((ev) => (
                              <li key={ev.evidence_id} className="readiness-list-item">
                                <div className="row-between">
                                  <span className="mono">{ev.evidence_code}</span>
                                  <Badge variant="neutral">
                                    {ev.status} ({ev.freshness_status})
                                  </Badge>
                                </div>
                                <div className="mono" style={{ fontSize: '0.74rem', color: 'var(--text-secondary)' }}>
                                  role: {ev.reviewer_role} &bull; kind: {ev.evidence_kind}
                                  {ev.gate_id ? ` • gate: ${ev.gate_id}` : ''}
                                </div>
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}
                    </div>
                  </details>
                );
              })}
            </div>

            {/* Owner Approval Refs (PlatformCountry scope only) */}
            {data.owner_approval_refs.length > 0 && (
              <div className="card stack-sm" data-testid="country-detail-approvals">
                <h3 style={{ fontSize: '0.95rem' }}>
                  Referenced Owner Approval Records ({data.owner_approval_refs.length})
                </h3>
                <ul className="readiness-list">
                  {data.owner_approval_refs.map((ap) => (
                    <li key={ap.id} className="readiness-list-item">
                      <div className="row-between">
                        <span className="mono">
                          <strong>{ap.decision_id}</strong>
                          {ap.auth_id ? ` / ${ap.auth_id}` : ''} &bull; {ap.scope_code}
                        </span>
                        <Badge variant={ap.effective_active ? 'success' : 'warning'}>
                          {ap.status}
                        </Badge>
                      </div>
                      <div className="mono" style={{ fontSize: '0.74rem', color: 'var(--text-secondary)' }}>
                        approved_on: {formatDateOnly(ap.approved_on)} &bull; approved_at:{' '}
                        {ap.approved_at ? formatUtcTimestamp(ap.approved_at) : 'NULL (date-only)'}
                      </div>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </>
        )}
      </div>
    </Modal>
  );
};
