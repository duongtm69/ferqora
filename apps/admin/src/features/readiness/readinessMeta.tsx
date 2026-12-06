import React from 'react';
import {
  AlertTriangle,
  CalendarOff,
  CheckCircle2,
  Clock,
  HelpCircle,
  MinusCircle,
  XOctagon,
} from 'lucide-react';
import type {
  ReadinessDomainId,
  ReadinessEvidenceClassification,
  ReadinessStatus,
  ReleaseAction,
} from '@ferqora/sdk';
import { Badge, type BadgeVariant } from '../../components/ui';

export const CANONICAL_STATUSES: readonly ReadinessStatus[] = [
  'READY',
  'CONDITIONAL',
  'BLOCKED',
  'PENDING_REVIEW',
  'UNKNOWN',
  'EXPIRED',
  'NOT_APPLICABLE',
] as const;

export interface CanonicalDomainMeta {
  readonly ordinal: number;
  readonly domain_id: ReadinessDomainId;
  readonly label: string;
  readonly shortLabel: string;
}

export const CANONICAL_DOMAINS: readonly CanonicalDomainMeta[] = [
  {
    ordinal: 1,
    domain_id: 'domain_01_legal_regulatory',
    label: 'Legal & Regulatory Review',
    shortLabel: 'Legal',
  },
  {
    ordinal: 2,
    domain_id: 'domain_02_country_sanctions',
    label: 'Country Registry & Sanctions',
    shortLabel: 'Sanctions',
  },
  {
    ordinal: 3,
    domain_id: 'domain_03_payment_rails',
    label: 'Payment Rails & Provider Availability',
    shortLabel: 'Payments',
  },
  {
    ordinal: 4,
    domain_id: 'domain_04_tax_invoicing',
    label: 'Tax, Invoicing & Reporting',
    shortLabel: 'Tax',
  },
  {
    ordinal: 5,
    domain_id: 'domain_05_shipping_fulfillment',
    label: 'Shipping & Fulfillment',
    shortLabel: 'Shipping',
  },
  {
    ordinal: 6,
    domain_id: 'domain_06_currency_fx',
    label: 'Currency, Settlement & FX',
    shortLabel: 'Currency/FX',
  },
  {
    ordinal: 7,
    domain_id: 'domain_07_privacy_data',
    label: 'Privacy & Cross-Border Data',
    shortLabel: 'Privacy',
  },
  {
    ordinal: 8,
    domain_id: 'domain_08_language_locale',
    label: 'Language, Locale & Timezone',
    shortLabel: 'Locale',
  },
  {
    ordinal: 9,
    domain_id: 'domain_09_support_disputes',
    label: 'Support, Refund, Dispute & Chargeback Operations',
    shortLabel: 'Disputes/Ops',
  },
  {
    ordinal: 10,
    domain_id: 'domain_10_security_operations',
    label: 'Security & Operational Readiness',
    shortLabel: 'Security/Ops',
  },
  {
    ordinal: 11,
    domain_id: 'domain_11_release_governance',
    label: 'Independent Release & Governance Approvals',
    shortLabel: 'Release/Gov',
  },
] as const;

export function domainLabelById(domainId: string): string {
  return CANONICAL_DOMAINS.find((d) => d.domain_id === domainId)?.label ?? domainId;
}

export interface ReleaseActionMeta {
  readonly action: ReleaseAction;
  readonly label: string;
  readonly authGate: string;
  readonly summary: string;
}

export const RELEASE_ACTIONS_META: readonly ReleaseActionMeta[] = [
  {
    action: 'remote_ci',
    label: 'Remote CI Execution',
    authGate: 'AUTH-01',
    summary: 'Authorized remote branch push and GitHub-hosted runner execution (local engineering success is NOT remote CI evidence).',
  },
  {
    action: 'oidc_signing',
    label: 'OIDC / Sigstore Signing',
    authGate: 'A5-A / AUTH-05',
    summary: 'Live GitHub OIDC + Fulcio/Cosign signing; blocked while release workflow is quarantined and environment protection is unverified.',
  },
  {
    action: 'rekor_disclosure',
    label: 'Rekor Public Disclosure',
    authGate: 'A5-B / AUTH-06',
    summary: 'Permanent immutable CT/Rekor transparency log submission; requires explicit owner disclosure approval.',
  },
  {
    action: 'github_release',
    label: 'GitHub Release Publication',
    authGate: 'AUTH-07',
    summary: 'Publishing tagged release artifacts; requires branch protection, environment protection, unquarantined workflow, and owner approval.',
  },
  {
    action: 'oci_publication',
    label: 'OCI Container Publication',
    authGate: 'AUTH-08',
    summary: 'Pushing multi-arch signed container images to an external registry; requires verified Buildx OCI runner evidence and owner approval.',
  },
  {
    action: 'public_beta',
    label: 'Public Beta Launch',
    authGate: 'A7 / AUTH-09',
    summary: 'Commercial/public beta go-live; strictly NO-GO while external pentest, legal, tax, signing, and governance gates remain open.',
  },
] as const;

export function releaseActionLabel(action: ReleaseAction): string {
  return RELEASE_ACTIONS_META.find((a) => a.action === action)?.label ?? action;
}

export function readinessStatusVariant(status: ReadinessStatus): BadgeVariant {
  switch (status) {
    case 'READY':
      return 'success';
    case 'CONDITIONAL':
    case 'PENDING_REVIEW':
      return 'warning';
    case 'BLOCKED':
    case 'EXPIRED':
      return 'danger';
    case 'UNKNOWN':
    case 'NOT_APPLICABLE':
    default:
      return 'neutral';
  }
}

export const ReadinessStatusBadge: React.FC<{
  status: ReadinessStatus;
  compact?: boolean;
}> = ({ status, compact = false }) => {
  const iconSize = compact ? 11 : 13;
  const icon = (() => {
    switch (status) {
      case 'READY':
        return <CheckCircle2 size={iconSize} aria-hidden="true" />;
      case 'CONDITIONAL':
        return <AlertTriangle size={iconSize} aria-hidden="true" />;
      case 'BLOCKED':
        return <XOctagon size={iconSize} aria-hidden="true" />;
      case 'PENDING_REVIEW':
        return <Clock size={iconSize} aria-hidden="true" />;
      case 'EXPIRED':
        return <CalendarOff size={iconSize} aria-hidden="true" />;
      case 'NOT_APPLICABLE':
        return <MinusCircle size={iconSize} aria-hidden="true" />;
      case 'UNKNOWN':
      default:
        return <HelpCircle size={iconSize} aria-hidden="true" />;
    }
  })();

  return (
    <Badge variant={readinessStatusVariant(status)}>
      {icon}
      <span className="mono">{status}</span>
    </Badge>
  );
};

export function evidenceClassificationLabel(
  cls: ReadinessEvidenceClassification | string
): { label: string; variant: BadgeVariant } {
  switch (cls) {
    case 'current':
      return { label: 'Verified current', variant: 'success' };
    case 'conditional':
      return { label: 'Review required', variant: 'warning' };
    case 'pending':
      return { label: 'Pending verification', variant: 'warning' };
    case 'missing':
      return { label: 'Evidence missing', variant: 'danger' };
    case 'expired':
      return { label: 'Expired', variant: 'danger' };
    case 'revoked':
      return { label: 'Revoked', variant: 'danger' };
    case 'rejected':
      return { label: 'Rejected', variant: 'danger' };
    case 'superseded':
      return { label: 'Superseded', variant: 'neutral' };
    default:
      return { label: cls, variant: 'neutral' };
  }
}

export const EvidenceClassificationBadge: React.FC<{
  classification: ReadinessEvidenceClassification | string;
}> = ({ classification }) => {
  const meta = evidenceClassificationLabel(classification);
  return <Badge variant={meta.variant}>{meta.label}</Badge>;
};

export function formatUtcTimestamp(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${d.toISOString().replace('T', ' ').slice(0, 19)} UTC`;
}

/**
 * Preserves date-only approval precision verbatim (`YYYY-MM-DD`).
 * Never invents a wall-clock time when `approved_at` is NULL.
 */
export function formatDateOnly(ymd: string | null | undefined): string {
  if (!ymd) return '—';
  return ymd;
}
