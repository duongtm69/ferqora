import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, CheckCircle2, Circle, RefreshCw, Sparkles } from 'lucide-react';
import type { AdminOnboardingStatusView } from '@ferqora/sdk';
import { useAuth } from '../auth/AuthContext';
import { useToast } from '../../components/ToastContext';
import { extractApiError, type FormattedApiError } from '../../lib/sdk';
import { hasPermission } from '../../lib/permissions';
import { Badge, ErrorBanner, LoadingSkeleton, PageHeader } from '../../components/ui';

export const OnboardingWizardPage: React.FC = () => {
  const { client, user } = useAuth();
  const { pushToast } = useToast();
  const canManage = hasPermission(user?.permissions, 'store.manage');

  const [status, setStatus] = useState<AdminOnboardingStatusView | null>(null);
  const [loading, setLoading] = useState(true);
  const [mutatingKey, setMutatingKey] = useState<string | null>(null);
  const [error, setError] = useState<FormattedApiError | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await client.adminGetOnboardingStatus();
      setStatus(res);
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void load();
  }, [load]);

  const toggleAcknowledge = async (stepKey: string, currentlyAcked: boolean) => {
    setMutatingKey(stepKey);
    setError(null);
    try {
      const next = await client.adminUpdateOnboardingState(
        currentlyAcked ? { unacknowledge_step: stepKey } : { acknowledge_step: stepKey }
      );
      setStatus(next);
      pushToast(
        currentlyAcked ? 'Step acknowledgment cleared.' : 'Onboarding step marked complete.',
        'success'
      );
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setMutatingKey(null);
    }
  };

  const toggleDismissed = async (dismissed: boolean) => {
    setMutatingKey('dismiss');
    setError(null);
    try {
      const next = await client.adminUpdateOnboardingState({ dismissed });
      setStatus(next);
      pushToast(dismissed ? 'Overview checklist banner hidden.' : 'Overview checklist banner restored.', 'default');
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setMutatingKey(null);
    }
  };

  return (
    <div className="stack-lg">
      <PageHeader
        title="Store Launch Checklist"
        subtitle="Guided 6-step setup verified automatically against your live PostgreSQL store configuration."
        actions={
          <div className="row">
            {status && (
              <Badge variant={status.is_complete ? 'success' : 'neutral'}>
                {status.completed_steps}/{status.total_steps} Complete ({status.percent_complete}%)
              </Badge>
            )}
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => void load()}>
              <RefreshCw size={14} aria-hidden="true" />
              Refresh
            </button>
          </div>
        }
      />

      <ErrorBanner error={error} onRetry={() => void load()} />

      {loading && !status ? (
        <LoadingSkeleton rows={6} />
      ) : status ? (
        <>
          <section className="card stack-md" aria-label="Onboarding progress summary">
            <div className="row-between" style={{ flexWrap: 'wrap', gap: 12 }}>
              <div className="row">
                <Sparkles size={18} color="var(--brand-primary)" aria-hidden="true" />
                <div>
                  <strong>
                    {status.is_complete
                      ? 'Your storefront is ready for commerce operations.'
                      : `${status.total_steps - status.completed_steps} setup step(s) remaining`}
                  </strong>
                  <div style={{ fontSize: '0.84rem', color: 'var(--text-secondary)' }}>
                    Signals auto-update as you publish products, configure inventory, shipping, tax, payments, and email.
                  </div>
                </div>
              </div>
              {canManage && !status.is_complete && (
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  disabled={mutatingKey === 'dismiss'}
                  onClick={() => void toggleDismissed(!status.dismissed_at)}
                >
                  {status.dismissed_at ? 'Show Overview Banner' : 'Hide Overview Banner'}
                </button>
              )}
            </div>
            <div
              role="progressbar"
              aria-valuenow={status.percent_complete}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-label="Store onboarding completion percentage"
              style={{
                width: '100%',
                height: 10,
                borderRadius: 999,
                backgroundColor: 'var(--bg-subtle)',
                overflow: 'hidden',
              }}
            >
              <div
                style={{
                  width: `${status.percent_complete}%`,
                  height: '100%',
                  backgroundColor: 'var(--brand-primary)',
                  transition: 'width 200ms ease',
                }}
              />
            </div>
          </section>

          <div className="stack-md" data-testid="onboarding-steps-list">
            {status.steps.map((step, index) => (
              <section key={step.key} className="card row-between" style={{ gap: 16, flexWrap: 'wrap' }}>
                <div className="row" style={{ alignItems: 'flex-start', gap: 12, flex: '1 1 360px' }}>
                  {step.completed ? (
                    <CheckCircle2 size={20} color="var(--status-success-text)" aria-hidden="true" style={{ marginTop: 2 }} />
                  ) : (
                    <Circle size={20} color="var(--text-secondary)" aria-hidden="true" style={{ marginTop: 2 }} />
                  )}
                  <div className="stack-xs">
                    <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
                      <strong>
                        {index + 1}. {step.title}
                      </strong>
                      {step.auto_detected ? (
                        <Badge variant="success">Auto-verified</Badge>
                      ) : step.acknowledged ? (
                        <Badge variant="neutral">Acknowledged</Badge>
                      ) : (
                        <Badge variant="warning">Pending</Badge>
                      )}
                    </div>
                    <p style={{ margin: 0, color: 'var(--text-secondary)', fontSize: '0.88rem' }}>
                      {step.description}
                    </p>
                  </div>
                </div>

                <div className="row" style={{ gap: 8 }}>
                  <Link to={step.action_path} className="btn btn-secondary btn-sm">
                    Open Setup
                    <ArrowRight size={14} aria-hidden="true" />
                  </Link>
                  {canManage && !step.auto_detected && (
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      disabled={mutatingKey === step.key}
                      onClick={() => void toggleAcknowledge(step.key, step.acknowledged)}
                    >
                      {step.acknowledged ? 'Clear Manual Check' : 'Mark Complete'}
                    </button>
                  )}
                </div>
              </section>
            ))}
          </div>
        </>
      ) : null}
    </div>
  );
};
