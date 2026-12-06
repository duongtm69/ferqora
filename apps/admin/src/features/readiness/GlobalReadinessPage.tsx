import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  ChevronLeft,
  ChevronRight,
  Eye,
  FileCheck2,
  Globe2,
  History,
  Layers,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
} from 'lucide-react';
import type {
  AdminReadinessApprovalsResponse,
  AdminReadinessAuditsResponse,
  AdminReadinessEvidenceResponse,
  AdminReadinessMatrixResponse,
  AdminReadinessOverviewResponse,
  OwnerApprovalRecordView,
  OwnerApprovalStatus,
  OwnerAuthId,
  ReadinessAuditEventKind,
  ReadinessAuditEventView,
  ReadinessDomainId,
  ReadinessEvidenceClassification,
  ReadinessEvidenceItemView,
  ReadinessEvidenceKind,
  ReadinessEvidenceStatus,
  ReadinessMatrixRow,
  ReadinessScopeKind,
  ReadinessStatus,
  ReleaseAction,
} from '@ferqora/sdk';
import { useAuth } from '../auth/AuthContext';
import { canAccessPlatformReadiness } from '../../lib/permissions';
import { extractApiError, type FormattedApiError } from '../../lib/sdk';
import {
  Badge,
  EmptyState,
  ErrorBanner,
  LoadingSkeleton,
  PageHeader,
  ResponsiveTable,
  type TableColumn,
} from '../../components/ui';
import { CountryDetailModal } from './CountryDetailModal';
import {
  CANONICAL_DOMAINS,
  CANONICAL_STATUSES,
  domainLabelById,
  EvidenceClassificationBadge,
  formatDateOnly,
  formatUtcTimestamp,
  ReadinessStatusBadge,
  RELEASE_ACTIONS_META,
  releaseActionLabel,
} from './readinessMeta';

type HubTab = 'overview' | 'matrix' | 'evidence' | 'approvals' | 'audits' | 'release';

const OWNER_AUTH_IDS: readonly OwnerAuthId[] = [
  'AUTH-01',
  'AUTH-02',
  'AUTH-03',
  'AUTH-04',
  'AUTH-05',
  'AUTH-06',
  'AUTH-07',
  'AUTH-08',
  'AUTH-09',
] as const;

const EVIDENCE_STATUSES: readonly ReadinessEvidenceStatus[] = [
  'pending',
  'verified',
  'conditional',
  'expired',
  'revoked',
  'rejected',
  'superseded',
] as const;

const EVIDENCE_KINDS: readonly ReadinessEvidenceKind[] = [
  'country_promotion_gate',
  'external_specialist_opinion',
  'external_pentest_report',
  'provider_live_verification',
  'technical_verification',
  'sanctions_feed_attestation',
  'release_governance_evidence',
] as const;

const EVIDENCE_CLASSIFICATIONS: readonly ReadinessEvidenceClassification[] = [
  'current',
  'missing',
  'expired',
  'revoked',
  'superseded',
  'pending',
  'conditional',
  'rejected',
] as const;

const APPROVAL_STATUSES: readonly OwnerApprovalStatus[] = [
  'not_authorized',
  'pending_owner_approval',
  'pending_country_readiness',
  'owner_direction_confirmed',
  'owner_approved',
  'superseded',
  'revoked',
  'expired',
] as const;

const AUDIT_EVENT_KINDS: readonly ReadinessAuditEventKind[] = [
  'evidence_recorded',
  'evidence_verified',
  'evidence_conditional',
  'evidence_expired',
  'evidence_revoked',
  'evidence_rejected',
  'evidence_superseded',
  'approval_projected',
  'approval_recorded',
  'approval_superseded',
  'approval_revoked',
  'approval_expired',
  'country_promotion_attempted',
  'country_promotion_rejected',
  'country_promotion_succeeded',
] as const;

const TABS: readonly { readonly id: HubTab; readonly label: string; readonly icon: React.ReactNode }[] = [
  { id: 'overview', label: 'Overview', icon: <ShieldCheck size={15} aria-hidden="true" /> },
  { id: 'matrix', label: 'Country Matrix', icon: <Globe2 size={15} aria-hidden="true" /> },
  { id: 'evidence', label: 'Evidence & Reviews', icon: <FileCheck2 size={15} aria-hidden="true" /> },
  { id: 'approvals', label: 'Owner Approvals', icon: <Layers size={15} aria-hidden="true" /> },
  { id: 'audits', label: 'Governance Audits', icon: <History size={15} aria-hidden="true" /> },
  { id: 'release', label: 'Release Governance', icon: <Activity size={15} aria-hidden="true" /> },
] as const;

export const GlobalReadinessPage: React.FC = () => {
  const { user, client } = useAuth();
  const isAuthorized = canAccessPlatformReadiness(user);

  const [activeTab, setActiveTab] = useState<HubTab>('overview');

  // Overview state
  const [overview, setOverview] = useState<AdminReadinessOverviewResponse | null>(null);
  const [overviewLoading, setOverviewLoading] = useState(false);
  const [overviewError, setOverviewError] = useState<FormattedApiError | null>(null);

  // Release Governance optional single-action filter
  const [releaseFilterAction, setReleaseFilterAction] = useState<ReleaseAction | ''>('');
  const [releaseOverview, setReleaseOverview] = useState<AdminReadinessOverviewResponse | null>(null);
  const [releaseLoading, setReleaseLoading] = useState(false);
  const [releaseError, setReleaseError] = useState<FormattedApiError | null>(null);

  // Country Matrix state
  const [matrix, setMatrix] = useState<AdminReadinessMatrixResponse | null>(null);
  const [matrixLoading, setMatrixLoading] = useState(false);
  const [matrixError, setMatrixError] = useState<FormattedApiError | null>(null);
  const [matrixScope, setMatrixScope] = useState<'platform_country' | 'store_market'>('platform_country');
  const [matrixCountry, setMatrixCountry] = useState('');
  const [matrixStatus, setMatrixStatus] = useState<ReadinessStatus | ''>('');
  const [matrixDomain, setMatrixDomain] = useState<ReadinessDomainId | ''>('');
  const [matrixPage, setMatrixPage] = useState(1);
  const [matrixLimit, setMatrixLimit] = useState(20);

  // Country Detail Modal state + focus return ref
  const [selectedCountry, setSelectedCountry] = useState<string | null>(null);
  const detailTriggerRef = useRef<HTMLButtonElement | null>(null);

  // Evidence Queue state
  const [evidence, setEvidence] = useState<AdminReadinessEvidenceResponse | null>(null);
  const [evidenceLoading, setEvidenceLoading] = useState(false);
  const [evidenceError, setEvidenceError] = useState<FormattedApiError | null>(null);
  const [evScope, setEvScope] = useState<ReadinessScopeKind | ''>('');
  const [evDomain, setEvDomain] = useState<ReadinessDomainId | ''>('');
  const [evCountry, setEvCountry] = useState('');
  const [evStatus, setEvStatus] = useState<ReadinessEvidenceStatus | ''>('');
  const [evKind, setEvKind] = useState<ReadinessEvidenceKind | ''>('');
  const [evClassification, setEvClassification] = useState<ReadinessEvidenceClassification | ''>('');
  const [evQueueMode, setEvQueueMode] = useState<'all' | 'external_review'>('all');
  const [evPage, setEvPage] = useState(1);
  const [evLimit, setEvLimit] = useState(25);

  // Owner Approvals state
  const [approvals, setApprovals] = useState<AdminReadinessApprovalsResponse | null>(null);
  const [approvalsLoading, setApprovalsLoading] = useState(false);
  const [approvalsError, setApprovalsError] = useState<FormattedApiError | null>(null);
  const [apDecisionId, setApDecisionId] = useState('');
  const [apAuthId, setApAuthId] = useState<OwnerAuthId | ''>('');
  const [apCountry, setApCountry] = useState('');
  const [apStatus, setApStatus] = useState<OwnerApprovalStatus | ''>('');
  const [apPage, setApPage] = useState(1);
  const [apLimit, setApLimit] = useState(25);

  // Governance Audits state
  const [audits, setAudits] = useState<AdminReadinessAuditsResponse | null>(null);
  const [auditsLoading, setAuditsLoading] = useState(false);
  const [auditsError, setAuditsError] = useState<FormattedApiError | null>(null);
  const [audEventKind, setAudEventKind] = useState<ReadinessAuditEventKind | ''>('');
  const [audScope, setAudScope] = useState<ReadinessScopeKind | ''>('');
  const [audCountry, setAudCountry] = useState('');
  const [audFrom, setAudFrom] = useState('');
  const [audTo, setAudTo] = useState('');
  const [audPage, setAudPage] = useState(1);
  const [audLimit, setAudLimit] = useState(25);

  // Monotonic request-sequence guards to discard out-of-order stale async responses
  const overviewReqSeq = useRef(0);
  const releaseReqSeq = useRef(0);
  const matrixReqSeq = useRef(0);
  const evidenceReqSeq = useRef(0);
  const approvalsReqSeq = useRef(0);
  const auditsReqSeq = useRef(0);

  const hasValidStoreContext = Boolean(user?.store_id && user.store_id.trim().length > 0);
  const authorizedStoreLabel = hasValidStoreContext
    ? `${user?.store_name ?? 'Current Store'} (${user?.store_slug ?? user?.store_id})`
    : null;

  const loadOverview = useCallback(async () => {
    if (!isAuthorized) return;
    const reqId = ++overviewReqSeq.current;
    setOverviewLoading(true);
    setOverviewError(null);
    try {
      const res = await client.adminGetReadinessOverview();
      if (reqId !== overviewReqSeq.current) return;
      setOverview(res);
    } catch (err) {
      if (reqId !== overviewReqSeq.current) return;
      setOverview(null);
      setOverviewError(extractApiError(err));
    } finally {
      if (reqId === overviewReqSeq.current) setOverviewLoading(false);
    }
  }, [client, isAuthorized]);

  const loadReleaseGovernance = useCallback(async () => {
    if (!isAuthorized) return;
    const reqId = ++releaseReqSeq.current;
    setReleaseLoading(true);
    setReleaseError(null);
    try {
      const res = await client.adminGetReadinessOverview(
        releaseFilterAction ? { release_action: releaseFilterAction } : undefined
      );
      if (reqId !== releaseReqSeq.current) return;
      setReleaseOverview(res);
    } catch (err) {
      if (reqId !== releaseReqSeq.current) return;
      setReleaseOverview(null);
      setReleaseError(extractApiError(err));
    } finally {
      if (reqId === releaseReqSeq.current) setReleaseLoading(false);
    }
  }, [client, isAuthorized, releaseFilterAction]);

  const loadMatrix = useCallback(async () => {
    if (!isAuthorized) return;
    const reqId = ++matrixReqSeq.current;
    if (matrixScope === 'store_market' && !hasValidStoreContext) {
      setMatrixLoading(false);
      setMatrix(null);
      setMatrixError(null);
      return;
    }
    const cleanCc = matrixCountry.trim().toUpperCase();
    if (cleanCc.length > 0 && !/^[A-Z]{2}$/.test(cleanCc)) {
      setMatrixLoading(false);
      setMatrixError({
        status: 400,
        code: 'INVALID_COUNTRY_CODE',
        message: 'Country code filter must be a 2-letter uppercase ISO 3166-1 code (e.g. US, DE, GB).',
        requestId: '',
        isStepUpRequired: false,
        isUnauthorized: false,
      });
      return;
    }
    setMatrixLoading(true);
    setMatrixError(null);
    try {
      const res = await client.adminListReadinessMatrix({
        scope: matrixScope,
        ...(cleanCc ? { country_code: cleanCc } : {}),
        ...(matrixStatus ? { status: matrixStatus } : {}),
        ...(matrixDomain ? { domain_id: matrixDomain } : {}),
        page: matrixPage,
        limit: Math.min(50, Math.max(1, matrixLimit)),
      });
      if (reqId !== matrixReqSeq.current) return;
      setMatrix(res);
    } catch (err) {
      if (reqId !== matrixReqSeq.current) return;
      setMatrix(null);
      setMatrixError(extractApiError(err));
    } finally {
      if (reqId === matrixReqSeq.current) setMatrixLoading(false);
    }
  }, [
    client,
    hasValidStoreContext,
    isAuthorized,
    matrixCountry,
    matrixDomain,
    matrixLimit,
    matrixPage,
    matrixScope,
    matrixStatus,
  ]);

  const loadEvidence = useCallback(async () => {
    if (!isAuthorized) return;
    const reqId = ++evidenceReqSeq.current;
    if (evScope === 'store_market' && !hasValidStoreContext) {
      setEvidenceLoading(false);
      setEvidence(null);
      setEvidenceError(null);
      return;
    }
    const cleanCc = evCountry.trim().toUpperCase();
    if (cleanCc.length > 0 && !/^[A-Z]{2}$/.test(cleanCc)) {
      setEvidenceLoading(false);
      setEvidenceError({
        status: 400,
        code: 'INVALID_COUNTRY_CODE',
        message: 'Country code filter must be a 2-letter uppercase ISO 3166-1 code.',
        requestId: '',
        isStepUpRequired: false,
        isUnauthorized: false,
      });
      return;
    }
    setEvidenceLoading(true);
    setEvidenceError(null);
    try {
      const effectiveClassification =
        evQueueMode === 'external_review' && !evClassification ? 'missing' : evClassification;
      const res = await client.adminListReadinessEvidence({
        ...(evScope ? { scope: evScope } : {}),
        ...(evDomain ? { domain_id: evDomain } : {}),
        ...(cleanCc ? { country_code: cleanCc } : {}),
        ...(evStatus ? { status: evStatus } : {}),
        ...(evKind ? { evidence_kind: evKind } : {}),
        ...(effectiveClassification ? { classification: effectiveClassification } : {}),
        page: evPage,
        limit: evLimit,
      });
      if (reqId !== evidenceReqSeq.current) return;
      setEvidence(res);
    } catch (err) {
      if (reqId !== evidenceReqSeq.current) return;
      setEvidence(null);
      setEvidenceError(extractApiError(err));
    } finally {
      if (reqId === evidenceReqSeq.current) setEvidenceLoading(false);
    }
  }, [
    client,
    evClassification,
    evCountry,
    evDomain,
    evKind,
    evLimit,
    evPage,
    evQueueMode,
    evScope,
    evStatus,
    hasValidStoreContext,
    isAuthorized,
  ]);

  const loadApprovals = useCallback(async () => {
    if (!isAuthorized) return;
    const reqId = ++approvalsReqSeq.current;
    const cleanCc = apCountry.trim().toUpperCase();
    if (cleanCc.length > 0 && !/^[A-Z]{2}$/.test(cleanCc)) {
      setApprovalsLoading(false);
      setApprovalsError({
        status: 400,
        code: 'INVALID_COUNTRY_CODE',
        message: 'Country code filter must be a 2-letter uppercase ISO 3166-1 code.',
        requestId: '',
        isStepUpRequired: false,
        isUnauthorized: false,
      });
      return;
    }
    setApprovalsLoading(true);
    setApprovalsError(null);
    try {
      const res = await client.adminListReadinessApprovals({
        ...(apDecisionId.trim() ? { decision_id: apDecisionId.trim() } : {}),
        ...(apAuthId ? { auth_id: apAuthId } : {}),
        ...(cleanCc ? { country_code: cleanCc } : {}),
        ...(apStatus ? { status: apStatus } : {}),
        page: apPage,
        limit: apLimit,
      });
      if (reqId !== approvalsReqSeq.current) return;
      setApprovals(res);
    } catch (err) {
      if (reqId !== approvalsReqSeq.current) return;
      setApprovals(null);
      setApprovalsError(extractApiError(err));
    } finally {
      if (reqId === approvalsReqSeq.current) setApprovalsLoading(false);
    }
  }, [apAuthId, apCountry, apDecisionId, apLimit, apPage, apStatus, client, isAuthorized]);

  const loadAudits = useCallback(async () => {
    if (!isAuthorized) return;
    const reqId = ++auditsReqSeq.current;
    if (audScope === 'store_market' && !hasValidStoreContext) {
      setAuditsLoading(false);
      setAudits(null);
      setAuditsError(null);
      return;
    }
    const cleanCc = audCountry.trim().toUpperCase();
    if (cleanCc.length > 0 && !/^[A-Z]{2}$/.test(cleanCc)) {
      setAuditsLoading(false);
      setAuditsError({
        status: 400,
        code: 'INVALID_COUNTRY_CODE',
        message: 'Country code filter must be a 2-letter uppercase ISO 3166-1 code.',
        requestId: '',
        isStepUpRequired: false,
        isUnauthorized: false,
      });
      return;
    }
    setAuditsLoading(true);
    setAuditsError(null);
    try {
      const res = await client.adminListReadinessAudits({
        ...(audEventKind ? { event_kind: audEventKind } : {}),
        ...(audScope ? { scope: audScope } : {}),
        ...(cleanCc ? { country_code: cleanCc } : {}),
        ...(audFrom.trim() ? { from: audFrom.trim() } : {}),
        ...(audTo.trim() ? { to: audTo.trim() } : {}),
        page: audPage,
        limit: audLimit,
      });
      if (reqId !== auditsReqSeq.current) return;
      setAudits(res);
    } catch (err) {
      if (reqId !== auditsReqSeq.current) return;
      setAudits(null);
      setAuditsError(extractApiError(err));
    } finally {
      if (reqId === auditsReqSeq.current) setAuditsLoading(false);
    }
  }, [
    audCountry,
    audEventKind,
    audFrom,
    audLimit,
    audPage,
    audScope,
    audTo,
    client,
    hasValidStoreContext,
    isAuthorized,
  ]);

  // Initial overview fetch
  useEffect(() => {
    if (isAuthorized) {
      void loadOverview();
    }
  }, [isAuthorized, loadOverview]);

  // Tab-specific fetch (zero full page reload)
  useEffect(() => {
    if (!isAuthorized) return;
    if (activeTab === 'matrix') void loadMatrix();
    else if (activeTab === 'evidence') void loadEvidence();
    else if (activeTab === 'approvals') void loadApprovals();
    else if (activeTab === 'audits') void loadAudits();
    else if (activeTab === 'release') void loadReleaseGovernance();
  }, [
    activeTab,
    isAuthorized,
    loadApprovals,
    loadAudits,
    loadEvidence,
    loadMatrix,
    loadReleaseGovernance,
  ]);

  const handleRefreshActive = () => {
    void loadOverview();
    if (activeTab === 'matrix') void loadMatrix();
    else if (activeTab === 'evidence') void loadEvidence();
    else if (activeTab === 'approvals') void loadApprovals();
    else if (activeTab === 'audits') void loadAudits();
    else if (activeTab === 'release') void loadReleaseGovernance();
  };

  if (!isAuthorized) {
    return (
      <div className="card stack-md" role="alert" data-testid="platform-readiness-unauthorized">
        <div className="row">
          <ShieldOff size={22} color="var(--status-danger-solid)" aria-hidden="true" />
          <h1 style={{ fontSize: '1.25rem' }}>Platform Governance Authority Required</h1>
        </div>
        <p style={{ color: 'var(--text-secondary)' }}>
          Access to Global Market Readiness requires an MFA-verified platform administrator session (
          <code className="mono">is_platform_admin = true</code>) with both{' '}
          <code className="mono">audit.read</code> and <code className="mono">store.manage</code>{' '}
          permissions. Backend RBAC remains authoritative.
        </p>
      </div>
    );
  }

  const activeEvaluatedAt =
    (activeTab === 'matrix' && matrix?.evaluated_at) ||
    (activeTab === 'evidence' && evidence?.evaluated_at) ||
    (activeTab === 'approvals' && approvals?.evaluated_at) ||
    (activeTab === 'audits' && audits?.evaluated_at) ||
    (activeTab === 'release' && (releaseOverview?.evaluated_at ?? overview?.evaluated_at)) ||
    overview?.evaluated_at ||
    null;

  const matrixColumns: TableColumn<ReadinessMatrixRow>[] = [
    {
      key: 'country_code',
      header: 'Country',
      render: (r) => (
        <div className="stack-xs">
          <span className="mono" style={{ fontWeight: 700 }}>
            {r.country_code}
          </span>
          <span style={{ fontSize: '0.78rem', color: 'var(--text-secondary)' }}>
            {r.official_name_en}
          </span>
        </div>
      ),
    },
    {
      key: 'overall_status',
      header: 'Overall Status',
      render: (r) => (
        <div className="row" style={{ gap: 6 }}>
          <ReadinessStatusBadge status={r.overall_status} compact />
          {r.overall_status === 'BLOCKED' && <Badge variant="danger">Blocked</Badge>}
        </div>
      ),
    },
    {
      key: 'domains',
      header: 'Domain Status Summary',
      render: (r) => {
        const blockedCnt = r.domains.filter((d) => d.status === 'BLOCKED').length;
        const expiredCnt = r.domains.filter((d) => d.status === 'EXPIRED').length;
        const pendingCnt = r.domains.filter((d) => d.status === 'PENDING_REVIEW').length;
        const readyCnt = r.domains.filter((d) => d.status === 'READY').length;
        return (
          <div className="row" style={{ gap: 4 }}>
            <Badge variant="neutral">{r.domains.length} domains</Badge>
            {blockedCnt > 0 && <Badge variant="danger">{blockedCnt} blocked</Badge>}
            {expiredCnt > 0 && <Badge variant="danger">{expiredCnt} expired</Badge>}
            {pendingCnt > 0 && <Badge variant="warning">{pendingCnt} pending</Badge>}
            {readyCnt > 0 && <Badge variant="success">{readyCnt} ready</Badge>}
          </div>
        );
      },
    },
    {
      key: 'blockers',
      header: 'Blockers / Conditions',
      render: (r) => (
        <span className="mono" style={{ fontSize: '0.8rem' }}>
          {r.blocker_count} blockers &bull; {r.condition_count} cond
        </span>
      ),
    },
    {
      key: 'evaluated',
      header: 'Evaluated',
      render: () => (
        <span className="mono" style={{ fontSize: '0.76rem', color: 'var(--text-secondary)' }}>
          {formatUtcTimestamp(matrix?.evaluated_at)}
        </span>
      ),
    },
    {
      key: 'actions',
      header: 'Inspect',
      align: 'right',
      render: (r) => (
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          data-testid={`inspect-country-${r.country_code}`}
          onClick={(e) => {
            detailTriggerRef.current = e.currentTarget;
            setSelectedCountry(r.country_code);
          }}
        >
          <Eye size={14} aria-hidden="true" />
          Details
        </button>
      ),
    },
  ];

  const evidenceColumns: TableColumn<ReadinessEvidenceItemView>[] = [
    {
      key: 'code',
      header: 'Evidence',
      render: (e) => (
        <div className="stack-xs">
          <span className="mono" style={{ fontWeight: 600 }}>
            {e.evidence_code}
          </span>
          <span className="mono" style={{ fontSize: '0.72rem', color: 'var(--text-secondary)' }}>
            {e.id.slice(0, 8)}
          </span>
        </div>
      ),
    },
    {
      key: 'scope',
      header: 'Scope & Target',
      render: (e) => (
        <div className="stack-xs">
          <Badge variant="neutral">{e.readiness_scope}</Badge>
          <span className="mono" style={{ fontSize: '0.75rem' }}>
            {e.country_code ?? 'Platform'}
            {e.store_id ? ` • store:${e.store_id.slice(0, 8)}` : ''}
          </span>
        </div>
      ),
    },
    {
      key: 'domain',
      header: 'Domain & Kind',
      render: (e) => (
        <div className="stack-xs">
          <span>{domainLabelById(e.domain_id)}</span>
          <span className="mono" style={{ fontSize: '0.74rem', color: 'var(--text-secondary)' }}>
            {e.evidence_kind}
            {e.gate_id ? ` (${e.gate_id})` : ''}
          </span>
        </div>
      ),
    },
    {
      key: 'classification',
      header: 'Classification & Status',
      render: (e) => (
        <div className="row" style={{ gap: 6 }}>
          <EvidenceClassificationBadge classification={e.effective_classification} />
          <Badge variant="neutral">{e.status}</Badge>
        </div>
      ),
    },
    {
      key: 'reviewer',
      header: 'Reviewer',
      render: (e) => (
        <div className="stack-xs mono" style={{ fontSize: '0.76rem' }}>
          <span>{e.reviewer_role}</span>
          <span style={{ color: 'var(--text-secondary)' }}>{e.reviewer_identifier}</span>
        </div>
      ),
    },
    {
      key: 'timestamps',
      header: 'Verified / Expires',
      render: (e) => (
        <div className="stack-xs mono" style={{ fontSize: '0.74rem' }}>
          <span>V: {formatUtcTimestamp(e.verified_at)}</span>
          <span>E: {formatUtcTimestamp(e.expires_at)}</span>
        </div>
      ),
    },
    {
      key: 'artifact',
      header: 'Artifact Ref',
      render: (e) => (
        <div className="stack-xs mono" style={{ fontSize: '0.73rem' }}>
          <span>{e.artifact_uri_or_ref}</span>
          {e.artifact_sha256 && (
            <span style={{ color: 'var(--text-secondary)' }}>
              sha256:{e.artifact_sha256.slice(0, 12)}…
            </span>
          )}
        </div>
      ),
    },
  ];

  const approvalColumns: TableColumn<OwnerApprovalRecordView>[] = [
    {
      key: 'decision',
      header: 'Decision / Auth',
      render: (a) => (
        <div className="stack-xs">
          <span className="mono" style={{ fontWeight: 700 }}>
            {a.decision_id}
            {a.auth_id ? ` / ${a.auth_id}` : ''}
          </span>
          <span className="mono" style={{ fontSize: '0.74rem', color: 'var(--text-secondary)' }}>
            {a.country_code ?? 'Global'} &bull; {a.scope_code}
          </span>
        </div>
      ),
    },
    {
      key: 'status',
      header: 'Status & Event',
      render: (a) => (
        <div className="stack-xs">
          <Badge
            variant={
              a.status === 'owner_approved' || a.status === 'owner_direction_confirmed'
                ? 'success'
                : a.status === 'not_authorized' || a.status === 'revoked' || a.status === 'expired'
                  ? 'danger'
                  : 'warning'
            }
          >
            {a.status}
          </Badge>
          <span className="mono" style={{ fontSize: '0.72rem', color: 'var(--text-secondary)' }}>
            {a.event_kind}
          </span>
        </div>
      ),
    },
    {
      key: 'actions',
      header: 'Permitted / Prohibited Actions',
      render: (a) => (
        <div className="stack-xs mono" style={{ fontSize: '0.73rem', maxWidth: 260 }}>
          <span>
            Allow: {a.permitted_actions.length > 0 ? a.permitted_actions.join(', ') : 'none'}
          </span>
          <span style={{ color: 'var(--text-secondary)' }}>
            Deny: {a.prohibited_actions.length > 0 ? a.prohibited_actions.join(', ') : 'none'}
          </span>
        </div>
      ),
    },
    {
      key: 'precision',
      header: 'Approved Date / Timestamp',
      render: (a) => (
        <div className="stack-xs mono" style={{ fontSize: '0.74rem' }}>
          <span>Date: {formatDateOnly(a.approved_on)}</span>
          <span style={{ color: 'var(--text-secondary)' }}>
            Time: {a.approved_at ? formatUtcTimestamp(a.approved_at) : '— (date-only)'}
          </span>
          {a.expires_at && <span>Exp: {formatUtcTimestamp(a.expires_at)}</span>}
        </div>
      ),
    },
    {
      key: 'provenance',
      header: 'Source Provenance',
      render: (a) => (
        <div className="stack-xs mono" style={{ fontSize: '0.72rem' }}>
          <span>{a.source_doc_path}</span>
          <span style={{ color: 'var(--text-secondary)' }}>
            git:{a.source_commit_sha.slice(0, 10)} &bull; sha:{a.source_doc_sha256.slice(0, 10)}
          </span>
          {a.supersedes_record_id && (
            <span>supersedes:{a.supersedes_record_id.slice(0, 8)}</span>
          )}
        </div>
      ),
    },
  ];

  const auditColumns: TableColumn<ReadinessAuditEventView>[] = [
    {
      key: 'time',
      header: 'Occurred At',
      render: (a) => <span className="mono">{formatUtcTimestamp(a.occurred_at)}</span>,
    },
    {
      key: 'event',
      header: 'Event Kind',
      render: (a) => <span className="mono">{a.event_kind}</span>,
    },
    {
      key: 'scope',
      header: 'Country / Store',
      render: (a) => (
        <span className="mono" style={{ fontSize: '0.78rem' }}>
          {a.country_code ?? 'Platform'}
          {a.store_id ? ` • store:${a.store_id.slice(0, 8)}` : ''}
        </span>
      ),
    },
    {
      key: 'actor',
      header: 'Actor',
      render: (a) => (
        <div className="stack-xs mono" style={{ fontSize: '0.75rem' }}>
          <span>{a.actor_type}</span>
          <span style={{ color: 'var(--text-secondary)' }}>{a.actor_ref}</span>
        </div>
      ),
    },
    {
      key: 'outcome',
      header: 'Outcome / Reason',
      render: (a) => (
        <div className="stack-xs">
          <Badge variant={a.outcome === 'blocked' || a.outcome === 'rejected' ? 'danger' : 'neutral'}>
            {a.outcome}
          </Badge>
          {a.reason_code && <span className="mono" style={{ fontSize: '0.72rem' }}>{a.reason_code}</span>}
        </div>
      ),
    },
    {
      key: 'refs',
      header: 'References & Correlation',
      render: (a) => (
        <div className="stack-xs mono" style={{ fontSize: '0.72rem', color: 'var(--text-secondary)' }}>
          {a.evidence_id && <span>ev:{a.evidence_id.slice(0, 8)}</span>}
          {a.owner_approval_id && <span>ap:{a.owner_approval_id.slice(0, 8)}</span>}
          {a.metadata.decision_id && <span>decision:{a.metadata.decision_id}</span>}
          <span>corr:{a.correlation_id.slice(0, 8)}</span>
        </div>
      ),
    },
  ];

  const activeReleaseGov = releaseOverview?.release_governance ?? overview?.release_governance ?? null;

  return (
    <div className="stack-lg" data-testid="global-readiness-hub">
      <PageHeader
        title="Global Market Readiness Hub"
        subtitle="Strictly read-only cross-domain readiness diagnostics, evidence coverage, owner approval provenance, and server-derived release governance posture."
        actions={
          <>
            <Badge variant="neutral">
              <Lock size={12} aria-hidden="true" />
              Read-Only Projection
            </Badge>
            {activeEvaluatedAt && (
              <span
                className="mono"
                data-testid="readiness-evaluated-at"
                style={{ fontSize: '0.78rem', color: 'var(--text-secondary)' }}
              >
                Evaluated: {formatUtcTimestamp(activeEvaluatedAt)}
              </span>
            )}
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              data-testid="readiness-refresh-btn"
              onClick={handleRefreshActive}
              disabled={overviewLoading || matrixLoading || evidenceLoading || approvalsLoading || auditsLoading}
            >
              <RefreshCw size={14} aria-hidden="true" />
              Refresh
            </button>
          </>
        }
      />

      {/* Read-Only Governance Boundary Banner */}
      <div className="banner banner-info" role="region" aria-label="Read-only visibility boundary">
        <div className="row" style={{ gap: 8 }}>
          <ShieldAlert size={18} aria-hidden="true" style={{ flexShrink: 0 }} />
          <div>
            <strong>Read-Only Visibility Layer — Zero Activation or Mutation Capability:</strong>{' '}
            This hub reads authoritative server-evaluated P5-12G-03 projections only. It cannot
            promote countries, activate payment/tax/FX/data-region providers, submit or revoke
            evidence, or authorize release/signing actions.
          </div>
        </div>
      </div>

      {/* Tab Bar (No Full Page Reload) */}
      <div className="tabs" role="tablist" aria-label="Global Readiness sections">
        {TABS.map((tab) => (
          <button
            key={tab.id}
            type="button"
            role="tab"
            id={`readiness-tab-${tab.id}`}
            aria-selected={activeTab === tab.id}
            aria-controls={`readiness-panel-${tab.id}`}
            className="tab-btn"
            data-testid={`tab-${tab.id}`}
            onClick={() => setActiveTab(tab.id)}
          >
            <span className="row" style={{ gap: 6 }}>
              {tab.icon}
              <span>{tab.label}</span>
            </span>
          </button>
        ))}
      </div>

      {/* =================================================================== */}
      {/* TAB 1: EXECUTIVE OVERVIEW                                           */}
      {/* =================================================================== */}
      {activeTab === 'overview' && (
        <section
          id="readiness-panel-overview"
          role="tabpanel"
          aria-labelledby="readiness-tab-overview"
          className="stack-lg"
          data-testid="readiness-overview-panel"
        >
          {overviewLoading && !overview && <LoadingSkeleton rows={6} />}
          {overviewError && (
            <ErrorBanner error={overviewError} onRetry={() => void loadOverview()} />
          )}

          {!overviewLoading && !overviewError && overview && (
            <>
              {/* A. Overall Platform Status */}
              <div className="kpi-grid" data-testid="overview-status-kpis">
                <div className="card">
                  <div className="kpi-label">Overall Platform Status</div>
                  <div style={{ marginTop: 10 }}>
                    <ReadinessStatusBadge status={overview.overall_status} />
                  </div>
                  <div className="kpi-meta mono">
                    Contract: {overview.contract_version}
                  </div>
                </div>
                <div className="card">
                  <div className="kpi-label">Country Readiness Status</div>
                  <div style={{ marginTop: 10 }}>
                    <ReadinessStatusBadge status={overview.overall_country_readiness_status} />
                  </div>
                  <div className="kpi-meta">
                    Commercial Auth:{' '}
                    <strong className="mono">
                      {overview.commercial_authorization_granted ? 'GRANTED' : 'NOT_GRANTED'}
                    </strong>
                  </div>
                </div>
                <div className="card">
                  <div className="kpi-label">Release Governance Status</div>
                  <div style={{ marginTop: 10 }}>
                    <ReadinessStatusBadge status={overview.overall_release_governance_status} />
                  </div>
                  <div className="kpi-meta mono">
                    Posture: {overview.release_governance.posture_source}
                  </div>
                </div>
                <div className="card">
                  <div className="kpi-label">Read-Only &amp; Evaluated Timestamp</div>
                  <div style={{ marginTop: 10 }}>
                    <Badge variant="neutral">
                      read_only_projection: {String(overview.read_only_projection)}
                    </Badge>
                  </div>
                  <div className="kpi-meta mono">{formatUtcTimestamp(overview.evaluated_at)}</div>
                </div>
              </div>

              {/* H. Mandatory Global Safety Boundary (Live API Values Only) */}
              <div className="card stack-md" data-testid="mandatory-safety-boundary">
                <div className="card-header" style={{ marginBottom: 0 }}>
                  <div>
                    <h2 className="card-title">Mandatory Global Safety &amp; Non-Activation Boundary</h2>
                    <p className="field-hint">
                      Live server-reported activation counters and authorization boundaries (zero
                      hardcoded or fabricated READY values).
                    </p>
                  </div>
                  <Badge variant="danger">
                    PUBLIC BETA:{' '}
                    {overview.release_governance.actions.find((a) => a.release_action === 'public_beta')
                      ?.overall_status === 'READY'
                      ? 'READY'
                      : 'NO-GO'}
                  </Badge>
                </div>

                <div className="readiness-safety-grid">
                  <div className="readiness-stat-box">
                    <span className="kpi-label">Countries Marked Supported</span>
                    <span className="kpi-value" data-testid="safety-supported-countries">
                      {overview.non_activation_indicators.countries_marked_supported}
                    </span>
                  </div>
                  <div className="readiness-stat-box">
                    <span className="kpi-label">Production Payment Providers Active</span>
                    <span className="kpi-value" data-testid="safety-live-payments">
                      {overview.non_activation_indicators.live_payment_providers_active}
                    </span>
                  </div>
                  <div className="readiness-stat-box">
                    <span className="kpi-label">Production FX Providers Active</span>
                    <span className="kpi-value" data-testid="safety-live-fx">
                      {overview.non_activation_indicators.live_fx_providers_active}
                    </span>
                  </div>
                  <div className="readiness-stat-box">
                    <span className="kpi-label">Active Data Residency Regions</span>
                    <span className="kpi-value" data-testid="safety-residency-regions">
                      {overview.non_activation_indicators.active_data_residency_regions}
                    </span>
                  </div>
                  <div className="readiness-stat-box">
                    <span className="kpi-label">External Tax Providers Active</span>
                    <span className="kpi-value">
                      {overview.non_activation_indicators.external_tax_providers_active}
                    </span>
                  </div>
                  <div className="readiness-stat-box">
                    <span className="kpi-label">External Specialist Reviews Verified</span>
                    <span className="kpi-value">
                      {overview.non_activation_indicators.external_specialist_reviews_verified}
                    </span>
                  </div>
                  <div className="readiness-stat-box">
                    <span className="kpi-label">External Signing / Rekor</span>
                    <div className="row" style={{ marginTop: 6 }}>
                      <ReadinessStatusBadge
                        status={
                          overview.release_governance.actions.find(
                            (a) => a.release_action === 'oidc_signing'
                          )?.overall_status ?? 'UNKNOWN'
                        }
                        compact
                      />
                      <ReadinessStatusBadge
                        status={
                          overview.release_governance.actions.find(
                            (a) => a.release_action === 'rekor_disclosure'
                          )?.overall_status ?? 'UNKNOWN'
                        }
                        compact
                      />
                    </div>
                  </div>
                  <div className="readiness-stat-box">
                    <span className="kpi-label">AUTH-01..AUTH-09 Authorized</span>
                    <span className="kpi-value" data-testid="safety-auth-active-count">
                      {
                        overview.owner_approvals_summary.auth_01_to_09_statuses.filter(
                          (a) => a.effective_active
                        ).length
                      }{' '}
                      / {overview.owner_approvals_summary.auth_01_to_09_statuses.length}
                    </span>
                  </div>
                </div>

                <div className="row" style={{ gap: 8, fontSize: '0.78rem', color: 'var(--text-secondary)' }}>
                  <span className="mono">
                    ISO 3166-1 Parity: {overview.parity_disclosures.iso_3166_1_parity}
                  </span>
                  <span>&bull;</span>
                  <span className="mono">
                    ISO 3166-2 Parity: {overview.parity_disclosures.iso_3166_2_official_parity}
                  </span>
                </div>
              </div>

              {/* B. Country Summary (Strictly Separating Stored 4-State vs Evaluated 7-State) */}
              <div className="grid-2" data-testid="overview-country-summary">
                <div className="card stack-md">
                  <h2 className="card-title">
                    Stored Platform Country Ledger (4-State, {overview.country_summary.total_active_countries}{' '}
                    Active Countries)
                  </h2>
                  <p className="field-hint">
                    Authoritative stored <code>platform_country_readiness</code> ledger counts
                    (distinct from 7-state evaluator outputs).
                  </p>
                  <div className="readiness-kv-grid">
                    <div>
                      <span className="kpi-label">Stored SUPPORTED</span>
                      <div className="kpi-value">{overview.country_summary.stored_supported_count}</div>
                    </div>
                    <div>
                      <span className="kpi-label">Stored CONDITIONAL</span>
                      <div className="kpi-value">{overview.country_summary.stored_conditional_count}</div>
                    </div>
                    <div>
                      <span className="kpi-label">Stored PENDING_REVIEW</span>
                      <div className="kpi-value">
                        {overview.country_summary.stored_pending_review_count}
                      </div>
                    </div>
                    <div>
                      <span className="kpi-label">Stored BLOCKED</span>
                      <div className="kpi-value">{overview.country_summary.stored_blocked_count}</div>
                    </div>
                    <div>
                      <span className="kpi-label">Active Hard-Blocked Countries</span>
                      <div className="kpi-value">
                        {overview.country_summary.active_hard_blocked_countries_count}
                      </div>
                    </div>
                  </div>
                </div>

                <div className="card stack-md" data-testid="overview-seven-statuses">
                  <h2 className="card-title">7-State Live Evaluator Status Distribution</h2>
                  <p className="field-hint">
                    Deterministic L0 evaluation across all 7 canonical statuses (
                    <code>NOT_APPLICABLE</code> applies only to the 3 allowlisted sub-checks, never
                    as domain-level READY).
                  </p>
                  <div className="readiness-status-dist">
                    {(
                      [
                        ['READY', overview.country_summary.evaluated_status_counts.ready],
                        ['CONDITIONAL', overview.country_summary.evaluated_status_counts.conditional],
                        ['BLOCKED', overview.country_summary.evaluated_status_counts.blocked],
                        [
                          'PENDING_REVIEW',
                          overview.country_summary.evaluated_status_counts.pending_review,
                        ],
                        ['UNKNOWN', overview.country_summary.evaluated_status_counts.unknown],
                        ['EXPIRED', overview.country_summary.evaluated_status_counts.expired],
                        [
                          'NOT_APPLICABLE',
                          overview.country_summary.evaluated_status_counts.not_applicable,
                        ],
                      ] as const
                    ).map(([status, count]) => (
                      <div key={status} className="row-between readiness-status-row">
                        <ReadinessStatusBadge status={status} compact />
                        <span className="mono" style={{ fontWeight: 700 }}>
                          {count}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>

              {/* C. Eleven Canonical Domains */}
              <div className="card stack-md" data-testid="overview-eleven-domains">
                <div className="card-header" style={{ marginBottom: 0 }}>
                  <div>
                    <h2 className="card-title">
                      Eleven Canonical Readiness Domains ({overview.domain_summaries.length})
                    </h2>
                    <p className="field-hint">
                      Per-domain evaluated country distribution and evidence coverage across all 11
                      domains in canonical order.
                    </p>
                  </div>
                </div>
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>#</th>
                        <th>Domain</th>
                        <th>Evaluated Distribution</th>
                        <th>Evidence Coverage</th>
                        <th style={{ textAlign: 'right' }}>Matrix</th>
                      </tr>
                    </thead>
                    <tbody>
                      {overview.domain_summaries.map((dom) => (
                        <tr key={dom.domain_id} data-testid={`domain-row-${dom.domain_id}`}>
                          <td className="mono">{dom.ordinal}</td>
                          <td>
                            <div style={{ fontWeight: 600 }}>{domainLabelById(dom.domain_id)}</div>
                            <div className="mono" style={{ fontSize: '0.74rem', color: 'var(--text-secondary)' }}>
                              {dom.domain_id}
                            </div>
                          </td>
                          <td>
                            <div className="row" style={{ gap: 4 }}>
                              {dom.status_counts.blocked > 0 && (
                                <Badge variant="danger">BLOCKED: {dom.status_counts.blocked}</Badge>
                              )}
                              {dom.status_counts.expired > 0 && (
                                <Badge variant="danger">EXPIRED: {dom.status_counts.expired}</Badge>
                              )}
                              {dom.status_counts.pending_review > 0 && (
                                <Badge variant="warning">
                                  PENDING_REVIEW: {dom.status_counts.pending_review}
                                </Badge>
                              )}
                              {dom.status_counts.unknown > 0 && (
                                <Badge variant="neutral">UNKNOWN: {dom.status_counts.unknown}</Badge>
                              )}
                              {dom.status_counts.conditional > 0 && (
                                <Badge variant="warning">
                                  CONDITIONAL: {dom.status_counts.conditional}
                                </Badge>
                              )}
                              {dom.status_counts.ready > 0 && (
                                <Badge variant="success">READY: {dom.status_counts.ready}</Badge>
                              )}
                            </div>
                          </td>
                          <td className="mono" style={{ fontSize: '0.78rem' }}>
                            total:{dom.evidence_total} &bull; cur:{dom.evidence_current_count} &bull;
                            exp:{dom.evidence_expired_count} &bull; rev:{dom.evidence_revoked_count}{' '}
                            &bull; pend:{dom.evidence_pending_count}
                          </td>
                          <td style={{ textAlign: 'right' }}>
                            <button
                              type="button"
                              className="btn btn-ghost btn-sm"
                              onClick={() => {
                                setMatrixDomain(dom.domain_id);
                                setMatrixPage(1);
                                setActiveTab('matrix');
                              }}
                            >
                              Filter Matrix
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* D. Three Independent Scopes */}
              <div className="card stack-md" data-testid="overview-three-scopes">
                <div>
                  <h2 className="card-title">Three Independent Readiness Scopes</h2>
                  <p className="field-hint">
                    <code>PlatformCountry</code>, <code>StoreMarket</code>, and{' '}
                    <code>PlatformReleaseGovernance</code> are strictly isolated scopes and cannot
                    imply each other&apos;s authorization.
                  </p>
                </div>
                <div className="grid-3">
                  {overview.scope_coverage.map((sc) => (
                    <div
                      key={sc.scope}
                      className="readiness-stat-box stack-xs"
                      data-testid={`scope-card-${sc.scope}`}
                    >
                      <div className="row-between">
                        <strong className="mono">{sc.scope}</strong>
                        <Badge variant="neutral">Total: {sc.evidence_total}</Badge>
                      </div>
                      <div className="mono" style={{ fontSize: '0.76rem', color: 'var(--text-secondary)' }}>
                        current:{sc.current_verified_count} &bull; conditional:{sc.conditional_count}{' '}
                        &bull; pending:{sc.pending_count}
                      </div>
                      <div className="mono" style={{ fontSize: '0.76rem', color: 'var(--text-secondary)' }}>
                        expired:{sc.expired_count} &bull; revoked:{sc.revoked_count} &bull;
                        superseded:{sc.superseded_count} &bull; rejected:{sc.rejected_count}
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* E. Evidence Summary & F. Owner Approval Summary */}
              <div className="grid-2">
                <div className="card stack-md" data-testid="overview-evidence-summary">
                  <h2 className="card-title">Evidence Ledger Summary</h2>
                  <div className="readiness-kv-grid">
                    <div>
                      <span className="kpi-label">Current Verified</span>
                      <div className="kpi-value">{overview.evidence_summary.current_verified_count}</div>
                    </div>
                    <div>
                      <span className="kpi-label">Conditional</span>
                      <div className="kpi-value">{overview.evidence_summary.conditional_count}</div>
                    </div>
                    <div>
                      <span className="kpi-label">Pending</span>
                      <div className="kpi-value">{overview.evidence_summary.pending_count}</div>
                    </div>
                    <div>
                      <span className="kpi-label">Missing Platform Gates</span>
                      <div className="kpi-value">
                        {overview.evidence_summary.missing_platform_country_gates_count}
                      </div>
                    </div>
                    <div>
                      <span className="kpi-label">Expired</span>
                      <div className="kpi-value">{overview.evidence_summary.expired_count}</div>
                    </div>
                    <div>
                      <span className="kpi-label">Revoked</span>
                      <div className="kpi-value">{overview.evidence_summary.revoked_count}</div>
                    </div>
                    <div>
                      <span className="kpi-label">Superseded</span>
                      <div className="kpi-value">{overview.evidence_summary.superseded_count}</div>
                    </div>
                    <div>
                      <span className="kpi-label">Rejected</span>
                      <div className="kpi-value">{overview.evidence_summary.rejected_count}</div>
                    </div>
                  </div>
                </div>

                <div className="card stack-md" data-testid="overview-approvals-summary">
                  <h2 className="card-title">Owner Approval Summary</h2>
                  <p className="field-hint">
                    <strong>Non-implication:</strong> A6-A global-first direction does NOT grant
                    A6-B country commercial authorization; A4 Option A does NOT grant AUTH-01..09.
                  </p>
                  <div className="readiness-kv-grid">
                    <div>
                      <span className="kpi-label">Active Approved</span>
                      <div className="kpi-value">
                        {overview.owner_approvals_summary.active_approved_count}
                      </div>
                    </div>
                    <div>
                      <span className="kpi-label">Direction Confirmed (A6-A)</span>
                      <div className="kpi-value">
                        {overview.owner_approvals_summary.owner_direction_confirmed_count}
                      </div>
                    </div>
                    <div>
                      <span className="kpi-label">Pending</span>
                      <div className="kpi-value">{overview.owner_approvals_summary.pending_count}</div>
                    </div>
                    <div>
                      <span className="kpi-label">Not Authorized</span>
                      <div className="kpi-value">
                        {overview.owner_approvals_summary.not_authorized_count}
                      </div>
                    </div>
                    <div>
                      <span className="kpi-label">A6-B Approved Countries</span>
                      <div className="kpi-value">
                        {overview.owner_approvals_summary.a6_b_approved_countries_count}
                      </div>
                    </div>
                    <div>
                      <span className="kpi-label">Revoked / Superseded / Expired</span>
                      <div className="kpi-value">
                        {overview.owner_approvals_summary.revoked_count} /{' '}
                        {overview.owner_approvals_summary.superseded_count} /{' '}
                        {overview.owner_approvals_summary.expired_count}
                      </div>
                    </div>
                  </div>
                </div>
              </div>

              {/* G. Release Governance Summary (All 6 Actions) */}
              <div className="card stack-md" data-testid="overview-release-governance">
                <div className="card-header" style={{ marginBottom: 0 }}>
                  <div>
                    <h2 className="card-title">Release Governance Summary (6 Release Actions)</h2>
                    <p className="field-hint">
                      Server-derived posture only. Local engineering success is NOT remote CI
                      execution evidence.
                    </p>
                  </div>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => setActiveTab('release')}
                  >
                    Open Release Diagnostics
                  </button>
                </div>
                <div className="grid-3">
                  {overview.release_governance.actions.map((act) => (
                    <div key={act.release_action} className="readiness-stat-box stack-xs">
                      <div className="row-between">
                        <strong>{releaseActionLabel(act.release_action)}</strong>
                        <ReadinessStatusBadge status={act.overall_status} compact />
                      </div>
                      <div className="mono" style={{ fontSize: '0.74rem', color: 'var(--text-secondary)' }}>
                        action: {act.release_action} &bull; blockers: {act.blocker_count}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </>
          )}
        </section>
      )}

      {/* =================================================================== */}
      {/* TAB 2: COUNTRY READINESS MATRIX                                     */}
      {/* =================================================================== */}
      {activeTab === 'matrix' && (
        <section
          id="readiness-panel-matrix"
          role="tabpanel"
          aria-labelledby="readiness-tab-matrix"
          className="stack-md"
          data-testid="readiness-matrix-panel"
        >
          <div className="card stack-md">
            <div className="readiness-filter-bar" role="search" aria-label="Country matrix filters">
              <div className="field">
                <label className="field-label" htmlFor="matrix-scope">
                  Evaluation Scope
                </label>
                <select
                  id="matrix-scope"
                  className="select"
                  data-testid="matrix-scope-select"
                  value={matrixScope}
                  onChange={(e) => {
                    setMatrixScope(e.target.value as 'platform_country' | 'store_market');
                    setMatrixPage(1);
                  }}
                >
                  <option value="platform_country">PlatformCountry (Global Platform)</option>
                  <option value="store_market">
                    StoreMarket — Authorized Current Store
                    {authorizedStoreLabel ? ` (${authorizedStoreLabel})` : ' (No Store Context)'}
                  </option>
                </select>
              </div>

              <div className="field">
                <label className="field-label" htmlFor="matrix-country">
                  Country Code (ISO-2)
                </label>
                <input
                  id="matrix-country"
                  className="input mono"
                  data-testid="matrix-country-input"
                  placeholder="e.g. US, DE, GB"
                  maxLength={2}
                  value={matrixCountry}
                  onChange={(e) => {
                    setMatrixCountry(e.target.value.toUpperCase());
                    setMatrixPage(1);
                  }}
                />
              </div>

              <div className="field">
                <label className="field-label" htmlFor="matrix-status">
                  Status
                </label>
                <select
                  id="matrix-status"
                  className="select"
                  data-testid="matrix-status-select"
                  value={matrixStatus}
                  onChange={(e) => {
                    setMatrixStatus(e.target.value as ReadinessStatus | '');
                    setMatrixPage(1);
                  }}
                >
                  <option value="">All 7 statuses</option>
                  {CANONICAL_STATUSES.map((s) => (
                    <option key={s} value={s}>
                      {s}
                    </option>
                  ))}
                </select>
              </div>

              <div className="field">
                <label className="field-label" htmlFor="matrix-domain">
                  Domain
                </label>
                <select
                  id="matrix-domain"
                  className="select"
                  data-testid="matrix-domain-select"
                  value={matrixDomain}
                  onChange={(e) => {
                    setMatrixDomain(e.target.value as ReadinessDomainId | '');
                    setMatrixPage(1);
                  }}
                >
                  <option value="">All 11 domains</option>
                  {CANONICAL_DOMAINS.map((d) => (
                    <option key={d.domain_id} value={d.domain_id}>
                      {d.ordinal}. {d.label}
                    </option>
                  ))}
                </select>
              </div>

              <div className="field">
                <label className="field-label" htmlFor="matrix-limit">
                  Page Size (max 50)
                </label>
                <select
                  id="matrix-limit"
                  className="select"
                  data-testid="matrix-limit-select"
                  value={String(matrixLimit)}
                  onChange={(e) => {
                    setMatrixLimit(Number(e.target.value));
                    setMatrixPage(1);
                  }}
                >
                  <option value="10">10 / page</option>
                  <option value="20">20 / page</option>
                  <option value="50">50 / page</option>
                </select>
              </div>
            </div>

            {matrixScope === 'store_market' && (
              <div className="banner banner-warning" data-testid="store-market-scope-notice">
                <div>
                  <strong>Authorized Current Store Only:</strong> The P5-12G-03 API derives{' '}
                  <code>StoreMarket</code> strictly from your authenticated session&apos;s{' '}
                  <code>principal.store_id()</code>
                  {authorizedStoreLabel ? (
                    <>
                      {' '}
                      (<strong>{authorizedStoreLabel}</strong>)
                    </>
                  ) : null}
                  . Cross-tenant store IDs are prohibited and global multi-store aggregation is not
                  simulated client-side.
                </div>
              </div>
            )}

            {matrixScope === 'store_market' && !hasValidStoreContext ? (
              <EmptyState
                title="StoreMarket Context Unavailable"
                description="Your current platform administrator session does not carry an active store context. Switch back to PlatformCountry or sign in with a valid store context."
              />
            ) : (
              <>
                {matrixLoading && <LoadingSkeleton rows={5} />}
                {matrixError && <ErrorBanner error={matrixError} onRetry={() => void loadMatrix()} />}
                {!matrixLoading && !matrixError && matrix && (
                  <>
                    <ResponsiveTable
                      columns={matrixColumns}
                      rows={matrix.items}
                      rowKey={(r) => `${r.scope_kind}-${r.country_code}`}
                      emptyTitle="No countries match the selected filters"
                      emptyDescription="Adjust country code, status, or domain filters to inspect other readiness rows."
                    />
                    <div className="row-between" data-testid="matrix-pagination">
                      <span className="mono" style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                        Page {matrix.pagination.page} of {Math.max(1, matrix.pagination.total_pages)} (
                        {matrix.pagination.total_items} total)
                      </span>
                      <div className="row">
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          data-testid="matrix-prev-btn"
                          disabled={!matrix.pagination.has_prev_page}
                          onClick={() => setMatrixPage((p) => Math.max(1, p - 1))}
                        >
                          <ChevronLeft size={14} aria-hidden="true" />
                          Previous
                        </button>
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          data-testid="matrix-next-btn"
                          disabled={!matrix.pagination.has_next_page}
                          onClick={() => setMatrixPage((p) => p + 1)}
                        >
                          Next
                          <ChevronRight size={14} aria-hidden="true" />
                        </button>
                      </div>
                    </div>
                  </>
                )}
              </>
            )}
          </div>
        </section>
      )}

      {/* =================================================================== */}
      {/* TAB 3: EVIDENCE & EXTERNAL REVIEW QUEUE                             */}
      {/* =================================================================== */}
      {activeTab === 'evidence' && (
        <section
          id="readiness-panel-evidence"
          role="tabpanel"
          aria-labelledby="readiness-tab-evidence"
          className="stack-md"
          data-testid="readiness-evidence-panel"
        >
          <div className="card stack-md">
            <div className="row-between">
              <div className="row" style={{ gap: 8 }}>
                <button
                  type="button"
                  className={`btn btn-sm ${evQueueMode === 'all' ? 'btn-primary' : 'btn-secondary'}`}
                  data-testid="evidence-mode-all"
                  onClick={() => {
                    setEvQueueMode('all');
                    setEvClassification('');
                    setEvPage(1);
                  }}
                >
                  All Evidence Records
                </button>
                <button
                  type="button"
                  className={`btn btn-sm ${evQueueMode === 'external_review' ? 'btn-primary' : 'btn-secondary'}`}
                  data-testid="evidence-mode-review-queue"
                  onClick={() => {
                    setEvQueueMode('external_review');
                    setEvClassification('missing');
                    setEvPage(1);
                  }}
                >
                  External Review &amp; Missing Gate Queue
                </button>
              </div>
              <span className="field-hint">
                Read-only ledger — missing gates are never fabricated as external review records.
              </span>
            </div>

            <div className="readiness-filter-bar" role="search" aria-label="Evidence queue filters">
              <div className="field">
                <label className="field-label" htmlFor="ev-scope">
                  Scope
                </label>
                <select
                  id="ev-scope"
                  className="select"
                  value={evScope}
                  onChange={(e) => {
                    setEvScope(e.target.value as ReadinessScopeKind | '');
                    setEvPage(1);
                  }}
                >
                  <option value="">All scopes</option>
                  <option value="platform_country">platform_country</option>
                  <option value="store_market">store_market (Current Store Only)</option>
                  <option value="platform_release_governance">platform_release_governance</option>
                </select>
              </div>

              <div className="field">
                <label className="field-label" htmlFor="ev-domain">
                  Domain
                </label>
                <select
                  id="ev-domain"
                  className="select"
                  value={evDomain}
                  onChange={(e) => {
                    setEvDomain(e.target.value as ReadinessDomainId | '');
                    setEvPage(1);
                  }}
                >
                  <option value="">All 11 domains</option>
                  {CANONICAL_DOMAINS.map((d) => (
                    <option key={d.domain_id} value={d.domain_id}>
                      {d.ordinal}. {d.shortLabel}
                    </option>
                  ))}
                </select>
              </div>

              <div className="field">
                <label className="field-label" htmlFor="ev-country">
                  Country (ISO-2)
                </label>
                <input
                  id="ev-country"
                  className="input mono"
                  placeholder="e.g. US"
                  maxLength={2}
                  value={evCountry}
                  onChange={(e) => {
                    setEvCountry(e.target.value.toUpperCase());
                    setEvPage(1);
                  }}
                />
              </div>

              <div className="field">
                <label className="field-label" htmlFor="ev-status">
                  Stored Status
                </label>
                <select
                  id="ev-status"
                  className="select"
                  value={evStatus}
                  onChange={(e) => {
                    setEvStatus(e.target.value as ReadinessEvidenceStatus | '');
                    setEvPage(1);
                  }}
                >
                  <option value="">All statuses</option>
                  {EVIDENCE_STATUSES.map((s) => (
                    <option key={s} value={s}>
                      {s}
                    </option>
                  ))}
                </select>
              </div>

              <div className="field">
                <label className="field-label" htmlFor="ev-kind">
                  Evidence Kind
                </label>
                <select
                  id="ev-kind"
                  className="select"
                  value={evKind}
                  onChange={(e) => {
                    setEvKind(e.target.value as ReadinessEvidenceKind | '');
                    setEvPage(1);
                  }}
                >
                  <option value="">All kinds</option>
                  {EVIDENCE_KINDS.map((k) => (
                    <option key={k} value={k}>
                      {k}
                    </option>
                  ))}
                </select>
              </div>

              <div className="field">
                <label className="field-label" htmlFor="ev-classification">
                  Classification
                </label>
                <select
                  id="ev-classification"
                  className="select"
                  data-testid="evidence-classification-select"
                  value={evClassification}
                  onChange={(e) => {
                    setEvClassification(e.target.value as ReadinessEvidenceClassification | '');
                    setEvPage(1);
                  }}
                >
                  <option value="">All classifications</option>
                  {EVIDENCE_CLASSIFICATIONS.map((c) => (
                    <option key={c} value={c}>
                      {c}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {evScope === 'store_market' && !hasValidStoreContext ? (
              <EmptyState
                title="StoreMarket Evidence Unavailable"
                description="Current session has no valid store context."
              />
            ) : (
              <>
                {evidenceLoading && <LoadingSkeleton rows={4} />}
                {evidenceError && (
                  <ErrorBanner error={evidenceError} onRetry={() => void loadEvidence()} />
                )}
                {!evidenceLoading && !evidenceError && evidence && (
                  <>
                    <div className="stack-sm">
                      <h3 style={{ fontSize: '0.95rem' }}>
                        Persisted Evidence Records ({evidence.pagination.total_items})
                      </h3>
                      <ResponsiveTable
                        columns={evidenceColumns}
                        rows={evidence.items}
                        rowKey={(e) => e.id}
                        emptyTitle="No persisted evidence records match"
                        emptyDescription="Zero evidence rows match the current filter. Missing required promotion gates are listed separately below."
                      />
                    </div>

                    {evidence.missing_requirements.length > 0 && (
                      <div className="card stack-sm" data-testid="evidence-missing-requirements">
                        <div className="row-between">
                          <h3 style={{ fontSize: '0.95rem' }}>
                            Missing Required Evidence ({evidence.total_missing_requirements})
                          </h3>
                          <EvidenceClassificationBadge classification="missing" />
                        </div>
                        <div className="table-wrap">
                          <table className="data-table">
                            <thead>
                              <tr>
                                <th>Country</th>
                                <th>Domain</th>
                                <th>Required Gate</th>
                                <th>Classification</th>
                                <th>Reason Code</th>
                              </tr>
                            </thead>
                            <tbody>
                              {evidence.missing_requirements.slice(0, 35).map((m, idx) => (
                                <tr key={`${m.country_code}-${m.gate_id}-${idx}`}>
                                  <td className="mono">{m.country_code ?? 'Platform'}</td>
                                  <td>{domainLabelById(m.domain_id)}</td>
                                  <td className="mono">{m.gate_id ?? m.external_gate_id ?? '—'}</td>
                                  <td>
                                    <EvidenceClassificationBadge classification={m.classification} />
                                  </td>
                                  <td className="mono">{m.reason_code}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    )}

                    <div className="row-between">
                      <span className="mono" style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                        Page {evidence.pagination.page} of{' '}
                        {Math.max(1, evidence.pagination.total_pages)} ({evidence.pagination.total_items}{' '}
                        records)
                      </span>
                      <div className="row">
                        <select
                          aria-label="Evidence page size"
                          className="select"
                          style={{ width: 'auto' }}
                          value={String(evLimit)}
                          onChange={(e) => {
                            setEvLimit(Number(e.target.value));
                            setEvPage(1);
                          }}
                        >
                          <option value="25">25 / page</option>
                          <option value="50">50 / page</option>
                          <option value="100">100 / page</option>
                        </select>
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          disabled={!evidence.pagination.has_prev_page}
                          onClick={() => setEvPage((p) => Math.max(1, p - 1))}
                        >
                          Previous
                        </button>
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          disabled={!evidence.pagination.has_next_page}
                          onClick={() => setEvPage((p) => p + 1)}
                        >
                          Next
                        </button>
                      </div>
                    </div>
                  </>
                )}
              </>
            )}
          </div>
        </section>
      )}

      {/* =================================================================== */}
      {/* TAB 4: OWNER APPROVAL HISTORY                                       */}
      {/* =================================================================== */}
      {activeTab === 'approvals' && (
        <section
          id="readiness-panel-approvals"
          role="tabpanel"
          aria-labelledby="readiness-tab-approvals"
          className="stack-md"
          data-testid="readiness-approvals-panel"
        >
          <div className="banner banner-warning" data-testid="approvals-non-implication-banner">
            <div className="stack-xs">
              <strong>Explicit Owner Approval Non-Implication Rules:</strong>
              <ul style={{ margin: '4px 0 0 18px', padding: 0 }}>
                <li>
                  <strong>A4 Option A</strong> (private GitHub Free governance posture) does{' '}
                  <strong>NOT</strong> authorize <code>AUTH-01</code> through <code>AUTH-09</code>.
                </li>
                <li>
                  <strong>A6-A</strong> (Global-first product direction) does <strong>NOT</strong>{' '}
                  authorize <strong>A6-B</strong> country-specific commercial activation.
                </li>
                <li>
                  <strong>AUTH-01..AUTH-09</strong> are strictly independent operation-specific
                  authorizations. Date-only approvals preserve <code>approved_on</code> without
                  inventing an approval timestamp.
                </li>
              </ul>
            </div>
          </div>

          <div className="card stack-md">
            <div className="readiness-filter-bar" role="search" aria-label="Owner approval filters">
              <div className="field">
                <label className="field-label" htmlFor="ap-decision">
                  Decision ID
                </label>
                <input
                  id="ap-decision"
                  className="input mono"
                  placeholder="A3, A4, A6-A, A6-B..."
                  value={apDecisionId}
                  onChange={(e) => {
                    setApDecisionId(e.target.value);
                    setApPage(1);
                  }}
                />
              </div>
              <div className="field">
                <label className="field-label" htmlFor="ap-auth">
                  Auth ID
                </label>
                <select
                  id="ap-auth"
                  className="select"
                  value={apAuthId}
                  onChange={(e) => {
                    setApAuthId(e.target.value as OwnerAuthId | '');
                    setApPage(1);
                  }}
                >
                  <option value="">All Auth IDs</option>
                  {OWNER_AUTH_IDS.map((id) => (
                    <option key={id} value={id}>
                      {id}
                    </option>
                  ))}
                </select>
              </div>
              <div className="field">
                <label className="field-label" htmlFor="ap-country">
                  Country (ISO-2)
                </label>
                <input
                  id="ap-country"
                  className="input mono"
                  placeholder="Optional"
                  maxLength={2}
                  value={apCountry}
                  onChange={(e) => {
                    setApCountry(e.target.value.toUpperCase());
                    setApPage(1);
                  }}
                />
              </div>
              <div className="field">
                <label className="field-label" htmlFor="ap-status">
                  Status
                </label>
                <select
                  id="ap-status"
                  className="select"
                  value={apStatus}
                  onChange={(e) => {
                    setApStatus(e.target.value as OwnerApprovalStatus | '');
                    setApPage(1);
                  }}
                >
                  <option value="">All statuses</option>
                  {APPROVAL_STATUSES.map((s) => (
                    <option key={s} value={s}>
                      {s}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {approvalsLoading && <LoadingSkeleton rows={5} />}
            {approvalsError && (
              <ErrorBanner error={approvalsError} onRetry={() => void loadApprovals()} />
            )}
            {!approvalsLoading && !approvalsError && approvals && (
              <>
                <ResponsiveTable
                  columns={approvalColumns}
                  rows={approvals.items}
                  rowKey={(a) => a.id}
                  emptyTitle="No owner approval records match"
                  emptyDescription="Adjust decision, auth ID, or status filters."
                />
                <div className="row-between">
                  <span className="mono" style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                    Page {approvals.pagination.page} of{' '}
                    {Math.max(1, approvals.pagination.total_pages)} ({approvals.pagination.total_items}{' '}
                    records)
                  </span>
                  <div className="row">
                    <select
                      aria-label="Approvals page size"
                      className="select"
                      style={{ width: 'auto' }}
                      value={String(apLimit)}
                      onChange={(e) => {
                        setApLimit(Number(e.target.value));
                        setApPage(1);
                      }}
                    >
                      <option value="25">25 / page</option>
                      <option value="50">50 / page</option>
                      <option value="100">100 / page</option>
                    </select>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      disabled={!approvals.pagination.has_prev_page}
                      onClick={() => setApPage((p) => Math.max(1, p - 1))}
                    >
                      Previous
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      disabled={!approvals.pagination.has_next_page}
                      onClick={() => setApPage((p) => p + 1)}
                    >
                      Next
                    </button>
                  </div>
                </div>
              </>
            )}
          </div>
        </section>
      )}

      {/* =================================================================== */}
      {/* TAB 5: UNIFIED GOVERNANCE AUDIT STREAM                              */}
      {/* =================================================================== */}
      {activeTab === 'audits' && (
        <section
          id="readiness-panel-audits"
          role="tabpanel"
          aria-labelledby="readiness-tab-audits"
          className="stack-md"
          data-testid="readiness-audits-panel"
        >
          <div className="card stack-md">
            <div className="readiness-filter-bar" role="search" aria-label="Governance audit filters">
              <div className="field">
                <label className="field-label" htmlFor="aud-event">
                  Event Kind
                </label>
                <select
                  id="aud-event"
                  className="select"
                  value={audEventKind}
                  onChange={(e) => {
                    setAudEventKind(e.target.value as ReadinessAuditEventKind | '');
                    setAudPage(1);
                  }}
                >
                  <option value="">All event kinds</option>
                  {AUDIT_EVENT_KINDS.map((k) => (
                    <option key={k} value={k}>
                      {k}
                    </option>
                  ))}
                </select>
              </div>
              <div className="field">
                <label className="field-label" htmlFor="aud-scope">
                  Scope
                </label>
                <select
                  id="aud-scope"
                  className="select"
                  value={audScope}
                  onChange={(e) => {
                    setAudScope(e.target.value as ReadinessScopeKind | '');
                    setAudPage(1);
                  }}
                >
                  <option value="">All scopes</option>
                  <option value="platform_country">platform_country</option>
                  <option value="store_market">store_market (Current Store Only)</option>
                  <option value="platform_release_governance">platform_release_governance</option>
                </select>
              </div>
              <div className="field">
                <label className="field-label" htmlFor="aud-country">
                  Country (ISO-2)
                </label>
                <input
                  id="aud-country"
                  className="input mono"
                  placeholder="Optional"
                  maxLength={2}
                  value={audCountry}
                  onChange={(e) => {
                    setAudCountry(e.target.value.toUpperCase());
                    setAudPage(1);
                  }}
                />
              </div>
              <div className="field">
                <label className="field-label" htmlFor="aud-from">
                  From (RFC 3339 UTC)
                </label>
                <input
                  id="aud-from"
                  className="input mono"
                  placeholder="2026-11-01T00:00:00Z"
                  value={audFrom}
                  onChange={(e) => {
                    setAudFrom(e.target.value);
                    setAudPage(1);
                  }}
                />
              </div>
              <div className="field">
                <label className="field-label" htmlFor="aud-to">
                  To (RFC 3339 UTC)
                </label>
                <input
                  id="aud-to"
                  className="input mono"
                  placeholder="2026-12-31T23:59:59Z"
                  value={audTo}
                  onChange={(e) => {
                    setAudTo(e.target.value);
                    setAudPage(1);
                  }}
                />
              </div>
            </div>

            {audScope === 'store_market' && !hasValidStoreContext ? (
              <EmptyState
                title="StoreMarket Audits Unavailable"
                description="Current session has no valid store context."
              />
            ) : (
              <>
                {auditsLoading && <LoadingSkeleton rows={5} />}
                {auditsError && <ErrorBanner error={auditsError} onRetry={() => void loadAudits()} />}
                {!auditsLoading && !auditsError && audits && (
                  <>
                    <ResponsiveTable
                      columns={auditColumns}
                      rows={audits.items}
                      rowKey={(a) => a.id}
                      emptyTitle="No governance audit events match"
                      emptyDescription="Ordinary read-only GET queries never insert audit records."
                    />
                    <div className="row-between">
                      <span className="mono" style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                        Page {audits.pagination.page} of{' '}
                        {Math.max(1, audits.pagination.total_pages)} ({audits.pagination.total_items}{' '}
                        events)
                      </span>
                      <div className="row">
                        <select
                          aria-label="Audits page size"
                          className="select"
                          style={{ width: 'auto' }}
                          value={String(audLimit)}
                          onChange={(e) => {
                            setAudLimit(Number(e.target.value));
                            setAudPage(1);
                          }}
                        >
                          <option value="25">25 / page</option>
                          <option value="50">50 / page</option>
                          <option value="100">100 / page</option>
                        </select>
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          disabled={!audits.pagination.has_prev_page}
                          onClick={() => setAudPage((p) => Math.max(1, p - 1))}
                        >
                          Previous
                        </button>
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          disabled={!audits.pagination.has_next_page}
                          onClick={() => setAudPage((p) => p + 1)}
                        >
                          Next
                        </button>
                      </div>
                    </div>
                  </>
                )}
              </>
            )}
          </div>
        </section>
      )}

      {/* =================================================================== */}
      {/* TAB 6: RELEASE GOVERNANCE DETAIL (6 ACTIONS)                        */}
      {/* =================================================================== */}
      {activeTab === 'release' && (
        <section
          id="readiness-panel-release"
          role="tabpanel"
          aria-labelledby="readiness-tab-release"
          className="stack-md"
          data-testid="readiness-release-panel"
        >
          <div className="card stack-md">
            <div className="row-between">
              <div>
                <h2 className="card-title">Server-Derived Release Governance Posture</h2>
                <p className="field-hint">
                  Strictly read-only diagnostics. No control exists to toggle quarantine, branch
                  protection, environment protection, signing, Rekor, OCI publication, or Public
                  Beta.
                </p>
              </div>
              <div className="field" style={{ minWidth: 220 }}>
                <label className="field-label" htmlFor="release-action-filter">
                  Filter Release Action
                </label>
                <select
                  id="release-action-filter"
                  className="select"
                  data-testid="release-action-select"
                  value={releaseFilterAction}
                  onChange={(e) => setReleaseFilterAction(e.target.value as ReleaseAction | '')}
                >
                  <option value="">All 6 Release Actions</option>
                  {RELEASE_ACTIONS_META.map((a) => (
                    <option key={a.action} value={a.action}>
                      {a.label} ({a.action})
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {releaseLoading && !activeReleaseGov && <LoadingSkeleton rows={4} />}
            {releaseError && (
              <ErrorBanner error={releaseError} onRetry={() => void loadReleaseGovernance()} />
            )}

            {activeReleaseGov && (
              <>
                <div className="readiness-safety-grid" data-testid="release-posture-controls">
                  <div className="readiness-stat-box">
                    <span className="kpi-label">Posture Source</span>
                    <div className="mono" style={{ marginTop: 6, fontWeight: 600 }}>
                      {activeReleaseGov.posture_source}
                    </div>
                  </div>
                  <div className="readiness-stat-box">
                    <span className="kpi-label">Server-Side Branch Protection</span>
                    <div style={{ marginTop: 6 }}>
                      <Badge
                        variant={
                          activeReleaseGov.has_server_side_branch_protection ? 'success' : 'danger'
                        }
                      >
                        {activeReleaseGov.has_server_side_branch_protection
                          ? 'VERIFIED'
                          : 'NOT_VERIFIED / BLOCKED'}
                      </Badge>
                    </div>
                  </div>
                  <div className="readiness-stat-box">
                    <span className="kpi-label">Server-Side Environment Protection</span>
                    <div style={{ marginTop: 6 }}>
                      <Badge
                        variant={
                          activeReleaseGov.has_server_side_env_protection ? 'success' : 'danger'
                        }
                      >
                        {activeReleaseGov.has_server_side_env_protection
                          ? 'VERIFIED'
                          : 'NOT_VERIFIED / BLOCKED'}
                      </Badge>
                    </div>
                  </div>
                  <div className="readiness-stat-box">
                    <span className="kpi-label">Release Workflow Quarantine</span>
                    <div style={{ marginTop: 6 }}>
                      <Badge
                        variant={activeReleaseGov.release_workflow_quarantined ? 'warning' : 'success'}
                      >
                        {activeReleaseGov.release_workflow_quarantined
                          ? 'QUARANTINED (R2)'
                          : 'UNQUARANTINED'}
                      </Badge>
                    </div>
                  </div>
                </div>

                {/* Distinct Governance Dimension Legend */}
                <div className="banner banner-info">
                  <div className="stack-xs" style={{ fontSize: '0.82rem' }}>
                    <strong>Governance Layer Separation:</strong>
                    <span>
                      1) Owner Strategy Decision (<code>A4 Option A</code>) &bull; 2) Written Owner
                      Approval &bull; 3) Operation-Specific Authorization (<code>AUTH-01..09</code>)
                      &bull; 4) External Evidence &bull; 5) Server-Side Branch Protection &bull; 6)
                      Server-Side Environment Protection &bull; 7) Release Workflow Quarantine &bull;
                      8) Actual Remote CI Execution (local test runs never satisfy remote CI).
                    </span>
                  </div>
                </div>

                <div className="grid-2" data-testid="release-actions-detail-grid">
                  {activeReleaseGov.actions.map((act) => {
                    const meta = RELEASE_ACTIONS_META.find((m) => m.action === act.release_action);
                    return (
                      <div
                        key={act.release_action}
                        className="card stack-sm"
                        data-testid={`release-action-card-${act.release_action}`}
                      >
                        <div className="row-between">
                          <div>
                            <h3 style={{ fontSize: '0.98rem' }}>
                              {meta?.label ?? act.release_action}
                            </h3>
                            <span className="mono" style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                              {act.release_action} &bull; Gate: {meta?.authGate ?? 'Owner Gate'}
                            </span>
                          </div>
                          <ReadinessStatusBadge status={act.overall_status} />
                        </div>
                        {meta && (
                          <p style={{ fontSize: '0.83rem', color: 'var(--text-secondary)' }}>
                            {meta.summary}
                          </p>
                        )}
                        <div className="row" style={{ gap: 6 }}>
                          <Badge variant={act.commercial_authorization_granted ? 'success' : 'danger'}>
                            Authorization:{' '}
                            {act.commercial_authorization_granted ? 'GRANTED' : 'NOT_GRANTED'}
                          </Badge>
                          <Badge variant="neutral">Blockers: {act.blocker_count}</Badge>
                          <Badge variant="neutral">Conditions: {act.condition_count}</Badge>
                        </div>
                        {act.blocker_codes.length > 0 && (
                          <div className="row" style={{ gap: 4 }}>
                            {act.blocker_codes.map((code) => (
                              <Badge key={code} variant="danger">
                                <span className="mono">{code}</span>
                              </Badge>
                            ))}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </>
            )}
          </div>
        </section>
      )}

      {/* Read-Only Country Detail Modal with Focus Return */}
      <CountryDetailModal
        open={selectedCountry !== null}
        countryCode={selectedCountry}
        scope={matrixScope}
        authorizedStoreLabel={authorizedStoreLabel}
        client={client}
        onClose={() => {
          setSelectedCountry(null);
          window.requestAnimationFrame(() => detailTriggerRef.current?.focus());
        }}
      />
    </div>
  );
};
