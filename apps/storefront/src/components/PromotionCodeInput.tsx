import React, { useState } from 'react';
import { Tag, X } from 'lucide-react';

export function PromotionCodeInput({
  appliedCode,
  disabled,
  onApply,
  onRemove,
}: {
  readonly appliedCode?: string | null;
  readonly disabled?: boolean;
  readonly onApply: (code: string) => Promise<{ ok: boolean; error?: string }>;
  readonly onRemove: () => Promise<boolean>;
}): React.JSX.Element {
  const [code, setCode] = useState('');
  const [feedbackError, setFeedbackError] = useState<string | null>(null);
  const [feedbackSuccess, setFeedbackSuccess] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedbackError(null);
    setFeedbackSuccess(null);
    const trimmed = code.trim();
    if (!trimmed) {
      setFeedbackError('Enter a promotion code first.');
      return;
    }
    setBusy(true);
    try {
      const res = await onApply(trimmed);
      if (res.ok) {
        setCode('');
        setFeedbackSuccess(`Code ${trimmed.toUpperCase()} applied.`);
      } else {
        setFeedbackError(res.error ?? 'Promotion code could not be applied.');
      }
    } finally {
      setBusy(false);
    }
  };

  const handleRemove = async () => {
    setFeedbackError(null);
    setFeedbackSuccess(null);
    setBusy(true);
    try {
      await onRemove();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      {appliedCode ? (
        <div
          className="sf-alert sf-alert-success"
          style={{ justifyContent: 'space-between', alignItems: 'center' }}
          data-testid="applied-coupon-banner"
        >
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontWeight: 600 }}>
            <Tag size={15} aria-hidden="true" />
            Coupon applied: <code className="sf-mono">{appliedCode}</code>
          </span>
          <button
            type="button"
            className="sf-btn sf-btn-ghost"
            style={{ minHeight: 32, padding: '4px 8px' }}
            onClick={() => void handleRemove()}
            disabled={disabled || busy}
            aria-label={`Remove promotion code ${appliedCode}`}
          >
            <X size={15} aria-hidden="true" />
            Remove
          </button>
        </div>
      ) : (
        <form onSubmit={(e) => void handleSubmit(e)} style={{ display: 'flex', gap: 8 }}>
          <label htmlFor="sf-coupon-input" className="sf-sr-only">
            Promotion code
          </label>
          <input
            id="sf-coupon-input"
            name="couponCode"
            className="sf-input"
            type="text"
            placeholder="Promo code (e.g. SAVE10)"
            value={code}
            onChange={(e) => setCode(e.target.value)}
            disabled={disabled || busy}
            autoComplete="off"
          />
          <button
            type="submit"
            className="sf-btn sf-btn-secondary"
            disabled={disabled || busy}
            data-testid="apply-coupon-btn"
          >
            Apply
          </button>
        </form>
      )}
      {feedbackError ? (
        <div className="sf-alert sf-alert-error" role="alert" data-testid="coupon-error">
          {feedbackError}
        </div>
      ) : null}
      {feedbackSuccess ? (
        <div className="sf-alert sf-alert-success" role="status">
          {feedbackSuccess}
        </div>
      ) : null}
    </div>
  );
}
