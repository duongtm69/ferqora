import React, { useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import { useAuth } from '../features/auth/AuthContext';
import { extractApiError } from '../lib/sdk';
import { ErrorBanner, Modal } from './ui';

export const StepUpMfaModal: React.FC = () => {
  const { pendingStepUp, cancelStepUp, verifyStepUp, completeStepUpSuccess } = useAuth();
  const [mode, setMode] = useState<'totp' | 'recovery'>('totp');
  const [code, setCode] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<ReturnType<typeof extractApiError> | null>(null);

  if (!pendingStepUp) return null;

  const onSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      await verifyStepUp(
        mode === 'totp' ? { totpCode: code.trim() } : { recoveryCode: code.trim() }
      );
      setCode('');
      completeStepUpSuccess();
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal open title="Step-Up MFA Verification Required" onClose={cancelStepUp}>
      <form className="stack-md" onSubmit={onSubmit}>
        <div className="banner banner-info">
          <div className="row" style={{ alignItems: 'flex-start' }}>
            <ShieldCheck size={18} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
            <div>
              Confirm your identity to proceed with <strong>{pendingStepUp.actionLabel}</strong>.
              Step-Up authorization remains active for 15 minutes.
            </div>
          </div>
        </div>

        <ErrorBanner error={error} />

        <div className="row">
          <button
            type="button"
            className={`btn btn-sm ${mode === 'totp' ? 'btn-primary' : 'btn-secondary'}`}
            onClick={() => {
              setMode('totp');
              setCode('');
            }}
          >
            Authenticator Code (TOTP)
          </button>
          <button
            type="button"
            className={`btn btn-sm ${mode === 'recovery' ? 'btn-primary' : 'btn-secondary'}`}
            onClick={() => {
              setMode('recovery');
              setCode('');
            }}
          >
            Recovery Code
          </button>
        </div>

        <div className="field">
          <label className="field-label" htmlFor="stepup-mfa-code">
            {mode === 'totp' ? '6-Digit Authenticator Code' : 'Single-Use Recovery Code'}
          </label>
          <input
            id="stepup-mfa-code"
            className="input mono"
            type="text"
            inputMode={mode === 'totp' ? 'numeric' : 'text'}
            autoComplete="one-time-code"
            placeholder={mode === 'totp' ? '123456' : 'FQRC-XXXX-XXXX-XXXX'}
            value={code}
            onChange={(e) => setCode(e.target.value)}
            required
          />
        </div>

        <div className="row" style={{ justifyContent: 'flex-end' }}>
          <button type="button" className="btn btn-secondary" onClick={cancelStepUp}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={submitting || !code.trim()}>
            {submitting ? 'Verifying...' : 'Verify & Continue'}
          </button>
        </div>
      </form>
    </Modal>
  );
};
