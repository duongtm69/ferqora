import React from 'react';
import { AlertCircle, PackageOpen, RefreshCw } from 'lucide-react';

export function ProductGridSkeleton({ count = 4 }: { readonly count?: number }): React.JSX.Element {
  return (
    <div className="sf-product-grid" aria-busy="true" aria-label="Loading products">
      {Array.from({ length: count }).map((_, idx) => (
        <div key={idx} className="sf-product-card">
          <div className="sf-skeleton" style={{ aspectRatio: '4 / 3', borderRadius: 0 }} />
          <div className="sf-product-body">
            <div className="sf-skeleton" style={{ height: 18, width: '75%' }} />
            <div className="sf-skeleton" style={{ height: 14, width: '45%' }} />
            <div className="sf-skeleton" style={{ height: 20, width: '35%', marginTop: 6 }} />
          </div>
        </div>
      ))}
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  readonly title: string;
  readonly description: string;
  readonly action?: React.ReactNode;
}): React.JSX.Element {
  return (
    <div className="sf-empty" role="status">
      <PackageOpen size={36} strokeWidth={1.6} aria-hidden="true" />
      <h2 style={{ fontSize: '19px' }}>{title}</h2>
      <p style={{ margin: 0, color: 'var(--sf-text-secondary)', maxWidth: '46ch', fontSize: '14px' }}>
        {description}
      </p>
      {action ? <div style={{ marginTop: 8 }}>{action}</div> : null}
    </div>
  );
}

export function ErrorState({
  title = 'Something went wrong',
  message,
  onRetry,
}: {
  readonly title?: string;
  readonly message: string;
  readonly onRetry?: () => void;
}): React.JSX.Element {
  return (
    <div className="sf-card" role="alert" style={{ maxWidth: 640, margin: '24px auto' }}>
      <div className="sf-alert sf-alert-error">
        <AlertCircle size={20} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          <strong>{title}</strong>
          <span>{message}</span>
        </div>
      </div>
      {onRetry ? (
        <div style={{ marginTop: 14 }}>
          <button type="button" className="sf-btn sf-btn-secondary" onClick={onRetry}>
            <RefreshCw size={15} aria-hidden="true" />
            Try again
          </button>
        </div>
      ) : null}
    </div>
  );
}

export function StatusBadge({
  label,
  tone = 'neutral',
}: {
  readonly label: string;
  readonly tone?: 'success' | 'warning' | 'danger' | 'neutral' | 'brand';
}): React.JSX.Element {
  return <span className={`sf-badge sf-badge-${tone}`}>{label}</span>;
}
