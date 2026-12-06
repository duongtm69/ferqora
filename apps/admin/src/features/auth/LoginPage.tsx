import React, { useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { KeyRound, Lock, ShieldCheck } from 'lucide-react';
import { createAdminSdkClient, extractApiError, type FormattedApiError } from '../../lib/sdk';
import { useAuth } from './AuthContext';
import { ErrorBanner } from '../../components/ui';

export const LoginPage: React.FC = () => {
  const { establishSession, sessionExpiredReason, clearExpiredReason } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const redirectTarget =
    (location.state as { from?: string } | null)?.from &&
    (location.state as { from?: string }).from !== '/login'
      ? (location.state as { from: string }).from
      : '/';

  const [step, setStep] = useState<'credentials' | 'mfa'>('credentials');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [challengeToken, setChallengeToken] = useState<string | null>(null);
  const [mfaMode, setMfaMode] = useState<'totp' | 'recovery'>('totp');
  const [mfaCode, setMfaCode] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<FormattedApiError | null>(null);

  const handleCredentialsSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    clearExpiredReason();
    setSubmitting(true);
    setError(null);
    try {
      const anonClient = createAdminSdkClient(null);
      const res = await anonClient.adminLogin({
        email: email.trim(),
        password,
      });
      // Immediately clear password from React state once submitted
      setPassword('');
      if (res.mfa_required && res.mfa_challenge_token) {
        setChallengeToken(res.mfa_challenge_token);
        setStep('mfa');
        return;
      }
      if (res.access_token) {
        await establishSession(res.access_token);
        navigate(redirectTarget, { replace: true });
        return;
      }
      setError({
        status: 401,
        code: 'MFA_CHALLENGE_REQUIRED',
        message: 'MFA verification is required to establish a staff session.',
        requestId: '',
        isStepUpRequired: false,
        isUnauthorized: true,
      });
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setSubmitting(false);
    }
  };

  const handleMfaSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!challengeToken) return;
    setSubmitting(true);
    setError(null);
    try {
      const anonClient = createAdminSdkClient(null);
      const res = await anonClient.adminVerifyMfa(
        mfaMode === 'totp'
          ? { totp_code: mfaCode.trim() }
          : { recovery_code: mfaCode.trim() },
        challengeToken
      );
      setMfaCode('');
      if (!res.access_token) {
        throw new Error('Server did not issue an authenticated session token');
      }
      await establishSession(res.access_token);
      navigate(redirectTarget, { replace: true });
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="auth-page">
      <div className="auth-card">
        <div className="row" style={{ marginBottom: 20 }}>
          <span className="brand-dot" aria-hidden="true">
            F
          </span>
          <div>
            <h1 style={{ fontSize: '1.25rem', fontWeight: 800 }}>FERQORA Merchant Admin</h1>
            <p style={{ fontSize: '0.82rem', color: 'var(--text-secondary)' }}>
              {step === 'credentials'
                ? 'Sign in with your store staff account'
                : 'Verify your TOTP authenticator or recovery code'}
            </p>
          </div>
        </div>

        <div className="stack-md">
          {sessionExpiredReason && (
            <div className="banner banner-warning" role="status">
              <span>{sessionExpiredReason}</span>
            </div>
          )}

          <ErrorBanner error={error} />

          {step === 'credentials' ? (
            <form className="stack-md" onSubmit={handleCredentialsSubmit} noValidate>
              <div className="field">
                <label className="field-label" htmlFor="admin-email">
                  Work Email
                </label>
                <input
                  id="admin-email"
                  name="email"
                  type="email"
                  className="input"
                  autoComplete="username"
                  placeholder="owner@ferqora.app"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                />
              </div>

              <div className="field">
                <label className="field-label" htmlFor="admin-password">
                  Password
                </label>
                <input
                  id="admin-password"
                  name="password"
                  type="password"
                  className="input"
                  autoComplete="current-password"
                  placeholder="Minimum 12 characters"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                />
              </div>

              <button
                type="submit"
                className="btn btn-primary"
                style={{ width: '100%' }}
                disabled={submitting || !email.trim() || !password}
              >
                <Lock size={16} aria-hidden="true" />
                {submitting ? 'Authenticating...' : 'Continue to MFA Verification'}
              </button>
            </form>
          ) : (
            <form className="stack-md" onSubmit={handleMfaSubmit} noValidate>
              <div className="banner banner-success">
                <div className="row" style={{ alignItems: 'flex-start' }}>
                  <ShieldCheck size={18} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
                  <div>
                    Credentials verified for <strong>{email}</strong>. Enter your authenticator
                    code to complete sign-in.
                  </div>
                </div>
              </div>

              <div className="row">
                <button
                  type="button"
                  className={`btn btn-sm ${mfaMode === 'totp' ? 'btn-primary' : 'btn-secondary'}`}
                  onClick={() => {
                    setMfaMode('totp');
                    setMfaCode('');
                  }}
                >
                  Authenticator (TOTP)
                </button>
                <button
                  type="button"
                  className={`btn btn-sm ${mfaMode === 'recovery' ? 'btn-primary' : 'btn-secondary'}`}
                  onClick={() => {
                    setMfaMode('recovery');
                    setMfaCode('');
                  }}
                >
                  Recovery Code
                </button>
              </div>

              <div className="field">
                <label className="field-label" htmlFor="admin-mfa-code">
                  {mfaMode === 'totp' ? '6-Digit TOTP Code' : 'Recovery Code'}
                </label>
                <input
                  id="admin-mfa-code"
                  name="mfa_code"
                  type="text"
                  inputMode={mfaMode === 'totp' ? 'numeric' : 'text'}
                  autoComplete="one-time-code"
                  className="input mono"
                  placeholder={mfaMode === 'totp' ? '123456' : 'FQRC-XXXX-XXXX-XXXX'}
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value)}
                  autoFocus
                  required
                />
              </div>

              <button
                type="submit"
                className="btn btn-primary"
                style={{ width: '100%' }}
                disabled={submitting || !mfaCode.trim()}
              >
                <KeyRound size={16} aria-hidden="true" />
                {submitting ? 'Verifying...' : 'Verify & Open Dashboard'}
              </button>

              <button
                type="button"
                className="btn btn-ghost"
                style={{ width: '100%' }}
                onClick={() => {
                  setStep('credentials');
                  setChallengeToken(null);
                  setMfaCode('');
                  setError(null);
                }}
              >
                Back to sign in
              </button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
};
