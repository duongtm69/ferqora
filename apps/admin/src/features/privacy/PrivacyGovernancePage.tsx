import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Database,
  FileDown,
  Globe2,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type {
  AdminPrivacyInventoryResponse,
  AdminPrivacyRegionsResponse,
  AdminRetentionPoliciesResponse,
  DataTransferStatus,
  DsarRequestType,
  PrivacyAuditEvent,
  PrivacyDsarRecord,
  PrivacyLegalHoldRecord,
} from '@ferqora/sdk';
import { useAuth } from '../auth/AuthContext';
import { useToast } from '../../components/ToastContext';
import { Badge, LoadingSkeleton, PageHeader } from '../../components/ui';

const DSAR_TYPES: readonly DsarRequestType[] = [
  'access',
  'export',
  'rectification',
  'erasure',
  'restriction',
  'objection',
];

const TRANSFER_STATUSES: readonly DataTransferStatus[] = [
  'not_assessed',
  'pending_review',
  'conditional',
  'approved',
  'blocked',
];

function badgeForDsarStatus(status: string): 'success' | 'warning' | 'danger' | 'neutral' {
  if (status === 'completed' || status === 'verified') return 'success';
  if (status === 'blocked_legal_hold' || status === 'rejected') return 'danger';
  if (status === 'partially_completed' || status === 'identity_verification_required') return 'warning';
  return 'neutral';
}

function badgeForTransferStatus(status: string): 'success' | 'warning' | 'danger' | 'neutral' {
  if (status === 'approved') return 'success';
  if (status === 'blocked') return 'danger';
  if (status === 'conditional' || status === 'pending_review') return 'warning';
  return 'neutral';
}

export const PrivacyGovernancePage: React.FC = () => {
  const { client, ensureStepUp } = useAuth();
  const { pushToast } = useToast();

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [inventory, setInventory] = useState<AdminPrivacyInventoryResponse | null>(null);
  const [dsars, setDsars] = useState<readonly PrivacyDsarRecord[]>([]);
  const [legalHolds, setLegalHolds] = useState<readonly PrivacyLegalHoldRecord[]>([]);
  const [retention, setRetention] = useState<AdminRetentionPoliciesResponse | null>(null);
  const [regions, setRegions] = useState<AdminPrivacyRegionsResponse | null>(null);
  const [audits, setAudits] = useState<readonly PrivacyAuditEvent[]>([]);

  // DSAR intake form
  const [dsarType, setDsarType] = useState<DsarRequestType>('export');
  const [dsarEmail, setDsarEmail] = useState('');
  const [submittingDsar, setSubmittingDsar] = useState(false);

  // Legal hold form
  const [holdScope, setHoldScope] = useState<'store' | 'customer' | 'order'>('store');
  const [holdReason, setHoldReason] = useState('LITIGATION_HOLD');
  const [holdAuthority, setHoldAuthority] = useState('COUNSEL-REF-001');
  const [savingHold, setSavingHold] = useState(false);

  // Region policy form
  const [regionCode, setRegionCode] = useState('EU-CENTRAL');
  const [dataLocation, setDataLocation] = useState('eu-central-1');
  const [processingLocation, setProcessingLocation] = useState('eu-central-1');
  const [transferStatus, setTransferStatus] = useState<DataTransferStatus>('pending_review');
  const [savingRegion, setSavingRegion] = useState(false);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [invRes, dsarRes, holdRes, retRes, regRes, audRes] = await Promise.all([
        client.adminGetPrivacyInventory(),
        client.adminListPrivacyDsars({ limit: 50 }),
        client.adminListPrivacyLegalHolds(),
        client.adminListPrivacyRetentionPolicies(),
        client.adminListPrivacyRegions(),
        client.adminListPrivacyAudits({ limit: 50 }),
      ]);
      setInventory(invRes);
      setDsars(dsarRes.items);
      setLegalHolds(holdRes.items);
      setRetention(retRes);
      setRegions(regRes);
      setAudits(audRes.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load privacy governance state');
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleCreateDsar = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!dsarEmail.trim()) return;
    setSubmittingDsar(true);
    try {
      const stepUp = await ensureStepUp('Create DSAR request');
      await client.adminCreatePrivacyDsar(
        {
          request_type: dsarType,
          subject_email: dsarEmail.trim(),
          pre_verified: true,
        },
        stepUp ? 'true' : ''
      );
      setDsarEmail('');
      pushToast('Auditable DSAR request created.', 'success');
      await loadAll();
    } catch (err) {
      pushToast(err instanceof Error ? err.message : 'Failed to create DSAR request', 'danger');
    } finally {
      setSubmittingDsar(false);
    }
  };

  const handleGenerateExport = async (dsarId: string) => {
    try {
      const stepUp = await ensureStepUp('Generate DSAR data export');
      const res = await client.adminGeneratePrivacyExport(
        dsarId,
        { format: 'json', ttl_seconds: 86400 },
        stepUp ? 'true' : ''
      );
      pushToast(
        `Encrypted export ${res.artifact.id.slice(0, 8)} ready (${res.artifact.byte_size} bytes).`,
        'success'
      );
      await loadAll();
    } catch (err) {
      pushToast(err instanceof Error ? err.message : 'Export generation failed', 'danger');
    }
  };

  const handleExecuteErasure = async (dsarId: string) => {
    try {
      const stepUp = await ensureStepUp('Execute DSAR erasure');
      const res = await client.adminErasePrivacyDsar(dsarId, stepUp ? 'true' : '');
      pushToast(
        `Erasure completed (status=${res.dsar.status}, tombstone=${res.tombstone_id.slice(0, 8)}, external_actions=${res.external_dsar_actions_executed}).`,
        'success'
      );
      await loadAll();
    } catch (err) {
      pushToast(err instanceof Error ? err.message : 'Erasure blocked or failed', 'danger');
    }
  };

  const handleCreateHold = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingHold(true);
    try {
      const stepUp = await ensureStepUp('Place legal hold');
      await client.adminCreatePrivacyLegalHold(
        {
          scope_type: holdScope,
          reason_code: holdReason.trim(),
          authority_reference: holdAuthority.trim(),
        },
        stepUp ? 'true' : ''
      );
      pushToast('Active legal hold placed. Erasure & automated retention blocked.', 'success');
      await loadAll();
    } catch (err) {
      pushToast(err instanceof Error ? err.message : 'Failed to place legal hold', 'danger');
    } finally {
      setSavingHold(false);
    }
  };

  const handleReleaseHold = async (holdId: string) => {
    try {
      const stepUp = await ensureStepUp('Release legal hold');
      await client.adminReleasePrivacyLegalHold(holdId, stepUp ? 'true' : '');
      pushToast('Legal hold released.', 'success');
      await loadAll();
    } catch (err) {
      pushToast(err instanceof Error ? err.message : 'Failed to release legal hold', 'danger');
    }
  };

  const handleSaveRegion = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingRegion(true);
    try {
      const stepUp = await ensureStepUp('Update data residency region policy');
      await client.adminUpsertPrivacyRegion(
        regionCode.trim().toUpperCase(),
        {
          data_location: dataLocation.trim(),
          processing_location: processingLocation.trim(),
          transfer_status: transferStatus,
        },
        stepUp ? 'true' : ''
      );
      pushToast('Cross-border data region policy saved.', 'success');
      await loadAll();
    } catch (err) {
      pushToast(err instanceof Error ? err.message : 'Region policy rejected', 'danger');
    } finally {
      setSavingRegion(false);
    }
  };

  if (loading) {
    return (
      <div className="stack-lg">
        <PageHeader
          title="Privacy & Data Governance"
          subtitle="DSAR lifecycle, data classification, legal holds, retention policies, and cross-border governance"
        />
        <LoadingSkeleton rows={6} />
      </div>
    );
  }

  return (
    <div className="stack-lg" data-testid="privacy-governance-page">
      <PageHeader
        title="Privacy & Data Governance"
        subtitle="Global-first technical privacy controls — DSAR workflow, encrypted exports, erasure tombstones, retention, legal holds, and data residency governance"
        actions={
          <button type="button" className="btn btn-secondary btn-sm" onClick={() => void loadAll()}>
            <RefreshCw size={15} aria-hidden="true" />
            Refresh
          </button>
        }
      />

      {error ? (
        <div className="card" role="alert" style={{ borderColor: 'var(--status-danger-solid)' }}>
          <strong>Error loading privacy governance data:</strong> {error}
        </div>
      ) : null}

      {/* Governance & Responsibility Boundary Banner */}
      <section className="card stack-sm" aria-label="Privacy engineering boundary notice">
        <div className="row" style={{ justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
          <div className="row" style={{ gap: 8 }}>
            <ShieldAlert size={20} color="var(--status-warning-solid)" aria-hidden="true" />
            <strong>Engineering Controls Only — Not Legal Compliance Certification</strong>
          </div>
          <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
            <Badge variant="warning" data-testid="active-residency-regions-badge">
              Active Data Residency Regions: {regions?.active_data_residency_regions ?? 0}
            </Badge>
            <Badge variant="neutral">
              Countries Supported: {inventory?.countries_marked_supported ?? 0}
            </Badge>
            <Badge variant="neutral">
              Default Destructive Retention Rules: {retention?.default_destructive_policies_seeded ?? 0}
            </Badge>
          </div>
        </div>
        <p style={{ margin: 0, color: 'var(--text-secondary)', fontSize: '0.9rem' }}>
          {inventory?.responsibility_boundary_note ??
            'FERQORA separates platform operator, merchant, and external provider data boundaries technically. Legal controller/processor classifications, statutory deadlines, DPAs, and regional transfer clearances require qualified counsel.'}
        </p>
      </section>

      {/* DSAR Queue & Intake */}
      <section className="card stack-md" aria-label="DSAR requests">
        <div className="row" style={{ justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
          <div className="row" style={{ gap: 8 }}>
            <FileDown size={18} aria-hidden="true" />
            <h2 style={{ margin: 0, fontSize: '1.1rem' }}>DSAR Requests ({dsars.length})</h2>
          </div>
          <span style={{ color: 'var(--text-secondary)', fontSize: '0.85rem' }}>
            All DSAR mutations require Step-Up MFA and are recorded in the zero-PII privacy audit log.
          </span>
        </div>

        <form onSubmit={handleCreateDsar} className="row" style={{ gap: 10, flexWrap: 'wrap' }}>
          <label className="sr-only" htmlFor="dsar-type-select">
            DSAR request type
          </label>
          <select
            id="dsar-type-select"
            className="input"
            value={dsarType}
            onChange={(e) => setDsarType(e.target.value as DsarRequestType)}
            style={{ width: 170 }}
          >
            {DSAR_TYPES.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>
          <label className="sr-only" htmlFor="dsar-email-input">
            Data subject email
          </label>
          <input
            id="dsar-email-input"
            type="email"
            className="input"
            placeholder="customer@example.com"
            value={dsarEmail}
            onChange={(e) => setDsarEmail(e.target.value)}
            required
            style={{ minWidth: 240, flex: 1 }}
          />
          <button
            type="submit"
            className="btn btn-primary btn-sm"
            disabled={submittingDsar}
            data-testid="create-dsar-btn"
          >
            {submittingDsar ? 'Creating...' : 'Create Verified DSAR'}
          </button>
        </form>

        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Type</th>
                <th>Status</th>
                <th>Verification</th>
                <th>External Dependencies</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {dsars.length === 0 ? (
                <tr>
                  <td colSpan={6} style={{ color: 'var(--text-secondary)' }}>
                    No DSAR requests recorded for this store yet.
                  </td>
                </tr>
              ) : (
                dsars.map((d) => (
                  <tr key={d.id}>
                    <td className="mono">{d.id.slice(0, 8)}</td>
                    <td>{d.request_type}</td>
                    <td>
                      <Badge variant={badgeForDsarStatus(d.status)}>{d.status}</Badge>
                    </td>
                    <td>{d.verification_status}</td>
                    <td>
                      {d.external_dependencies_json.length > 0
                        ? `${d.external_dependencies_json.length} manual follow-up`
                        : 'None'}
                    </td>
                    <td>
                      <div className="row" style={{ gap: 6 }}>
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          onClick={() => void handleGenerateExport(d.id)}
                          disabled={d.verification_status !== 'verified'}
                        >
                          Export JSON
                        </button>
                        <button
                          type="button"
                          className="btn btn-danger btn-sm"
                          onClick={() => void handleExecuteErasure(d.id)}
                          disabled={d.verification_status !== 'verified'}
                        >
                          Execute Erasure
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Legal Holds & Cross-Border Residency Grid */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(340px, 1fr))', gap: 16 }}>
        <section className="card stack-md" aria-label="Legal holds">
          <div className="row" style={{ gap: 8 }}>
            <Lock size={18} aria-hidden="true" />
            <h2 style={{ margin: 0, fontSize: '1.1rem' }}>Legal Holds ({legalHolds.length})</h2>
          </div>
          <form onSubmit={handleCreateHold} className="stack-sm">
            <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
              <select
                aria-label="Legal hold scope"
                className="input"
                value={holdScope}
                onChange={(e) => setHoldScope(e.target.value as 'store' | 'customer' | 'order')}
                style={{ width: 130 }}
              >
                <option value="store">store</option>
                <option value="customer">customer</option>
                <option value="order">order</option>
              </select>
              <input
                aria-label="Legal hold reason code"
                className="input"
                value={holdReason}
                onChange={(e) => setHoldReason(e.target.value)}
                placeholder="Reason code"
                required
                style={{ flex: 1 }}
              />
            </div>
            <div className="row" style={{ gap: 8 }}>
              <input
                aria-label="Authority reference"
                className="input"
                value={holdAuthority}
                onChange={(e) => setHoldAuthority(e.target.value)}
                placeholder="Authority / case reference"
                required
                style={{ flex: 1 }}
              />
              <button type="submit" className="btn btn-primary btn-sm" disabled={savingHold}>
                Place Hold
              </button>
            </div>
          </form>
          {legalHolds.length === 0 ? (
            <p style={{ margin: 0, color: 'var(--text-secondary)', fontSize: '0.88rem' }}>
              No legal holds recorded.
            </p>
          ) : (
            <div className="stack-xs">
              {legalHolds.map((h) => (
                <div
                  key={h.id}
                  className="row"
                  style={{ justifyContent: 'space-between', padding: '6px 0', borderBottom: '1px solid var(--border-subtle)' }}
                >
                  <div>
                    <strong className="mono">{h.reason_code}</strong>{' '}
                    <Badge variant={h.status === 'active' ? 'danger' : 'neutral'}>{h.status}</Badge>
                    <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                      Scope: {h.scope_type} · Ref: {h.authority_reference}
                    </div>
                  </div>
                  {h.status === 'active' ? (
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => void handleReleaseHold(h.id)}
                    >
                      Release
                    </button>
                  ) : null}
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="card stack-md" aria-label="Cross-border data regions">
          <div className="row" style={{ gap: 8 }}>
            <Globe2 size={18} aria-hidden="true" />
            <h2 style={{ margin: 0, fontSize: '1.1rem' }}>
              Cross-Border Transfer & Residency ({regions?.items.length ?? 0})
            </h2>
          </div>
          <p style={{ margin: 0, color: 'var(--text-secondary)', fontSize: '0.86rem' }}>
            Promoting a region to <code>approved</code> fails closed (<code>DATA_RESIDENCY_APPROVAL_NOT_AUTHORIZED</code>) without both owner and specialist clearance references.
          </p>
          <form onSubmit={handleSaveRegion} className="stack-sm">
            <div className="row" style={{ gap: 8 }}>
              <input
                aria-label="Region code"
                className="input"
                value={regionCode}
                onChange={(e) => setRegionCode(e.target.value)}
                placeholder="EU-CENTRAL"
                required
                style={{ flex: 1 }}
              />
              <select
                aria-label="Transfer status"
                className="input"
                value={transferStatus}
                onChange={(e) => setTransferStatus(e.target.value as DataTransferStatus)}
                style={{ width: 165 }}
              >
                {TRANSFER_STATUSES.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </div>
            <div className="row" style={{ gap: 8 }}>
              <input
                aria-label="Data storage location"
                className="input"
                value={dataLocation}
                onChange={(e) => setDataLocation(e.target.value)}
                placeholder="Storage region"
                required
                style={{ flex: 1 }}
              />
              <input
                aria-label="Processing location"
                className="input"
                value={processingLocation}
                onChange={(e) => setProcessingLocation(e.target.value)}
                placeholder="Processing region"
                required
                style={{ flex: 1 }}
              />
              <button type="submit" className="btn btn-primary btn-sm" disabled={savingRegion}>
                Save
              </button>
            </div>
          </form>
          {(regions?.items ?? []).map((r) => (
            <div
              key={r.id}
              className="row"
              style={{ justifyContent: 'space-between', padding: '6px 0', borderBottom: '1px solid var(--border-subtle)' }}
            >
              <div>
                <strong className="mono">{r.region_code}</strong> ({r.data_location} → {r.processing_location})
              </div>
              <Badge variant={badgeForTransferStatus(r.transfer_status)}>{r.transfer_status}</Badge>
            </div>
          ))}
        </section>
      </div>

      {/* Global Data Classification Inventory */}
      <section className="card stack-md" aria-label="Global data classification inventory">
        <div className="row" style={{ justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
          <div className="row" style={{ gap: 8 }}>
            <Database size={18} aria-hidden="true" />
            <h2 style={{ margin: 0, fontSize: '1.1rem' }}>
              Global Data Inventory ({inventory?.entries.length ?? 0} Surfaces)
            </h2>
          </div>
          <Badge variant="neutral">
            Retention unknown policy: {retention?.unknown_policy_behavior ?? 'RETENTION_POLICY_CONFIGURATION_REQUIRED'}
          </Badge>
        </div>

        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Table / Surface</th>
                <th>Category</th>
                <th>Ownership</th>
                <th>Exportable</th>
                <th>Deletion Policy</th>
                <th>Schema v15</th>
              </tr>
            </thead>
            <tbody>
              {(inventory?.entries ?? []).slice(0, 14).map((e, idx) => (
                <tr key={`${e.table_name}-${idx}`}>
                  <td className="mono">{e.table_name}</td>
                  <td>{e.category}</td>
                  <td>{e.tenant_ownership}</td>
                  <td>{e.export_eligible ? 'Yes' : 'Excluded'}</td>
                  <td>{e.deletion_policy}</td>
                  <td>
                    <Badge variant={e.implemented_in_schema_v15 ? 'success' : 'neutral'}>
                      {e.implemented_in_schema_v15 ? 'Implemented' : 'Not Implemented'}
                    </Badge>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Privacy Audit Trail */}
      <section className="card stack-sm" aria-label="Privacy audit log">
        <div className="row" style={{ gap: 8 }}>
          <ShieldCheck size={18} aria-hidden="true" />
          <h2 style={{ margin: 0, fontSize: '1.1rem' }}>
            Data-Minimized Privacy Audit Events ({audits.length})
          </h2>
        </div>
        {audits.length === 0 ? (
          <p style={{ margin: 0, color: 'var(--text-secondary)', fontSize: '0.88rem' }}>
            No privacy governance audit events recorded yet.
          </p>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Event</th>
                  <th>Actor</th>
                  <th>Target</th>
                  <th>Outcome</th>
                  <th>Policy Version</th>
                </tr>
              </thead>
              <tbody>
                {audits.slice(0, 15).map((a) => (
                  <tr key={a.id}>
                    <td className="mono">{a.event_kind}</td>
                    <td>{a.actor_type}</td>
                    <td className="mono">{a.target_type}</td>
                    <td>
                      <Badge variant="neutral">{a.outcome}</Badge>
                    </td>
                    <td className="mono">{a.policy_version ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <div className="row" style={{ gap: 6, color: 'var(--text-secondary)', fontSize: '0.82rem' }}>
        <AlertTriangle size={14} aria-hidden="true" />
        <span>
          No real customer data deletion or external provider DSAR dispatch is executed automatically.
        </span>
      </div>
    </div>
  );
};
