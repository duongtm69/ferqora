import React from 'react';
import type { Money } from '@ferqora/sdk';
import { computeDiscountPercent, formatMoney } from '../lib/money';
import { useI18n } from '../features/i18n/I18nContext';
import { useFx } from '../features/fx/FxContext';

export function PriceDisplay({
  price,
  compareAt,
  locale,
  size = 'md',
}: {
  readonly price: Money;
  readonly compareAt?: Money | null;
  readonly locale?: string;
  readonly size?: 'md' | 'lg';
}): React.JSX.Element {
  const { locale: activeLocale } = useI18n();
  const { formatIndicativeEstimate } = useFx();
  const effectiveLocale = locale ?? activeLocale;
  const discountPct = computeDiscountPercent(price, compareAt);
  const indicativeEstimate = formatIndicativeEstimate(price);
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
      <div className="sf-price-row">
        <span
          className="sf-price-current sf-tabular"
          style={size === 'lg' ? { fontSize: '24px' } : undefined}
          data-currency={price.currency}
        >
          {formatMoney(price, effectiveLocale)}
        </span>
        {compareAt && compareAt.amount_minor > price.amount_minor && (
          <span className="sf-price-compare sf-tabular">{formatMoney(compareAt, effectiveLocale)}</span>
        )}
        {discountPct !== null && <span className="sf-badge sf-badge-brand">Save {discountPct}%</span>}
      </div>
      {indicativeEstimate ? (
        <div
          className="sf-tabular"
          data-testid="indicative-fx-estimate"
          data-display-currency={indicativeEstimate.converted.currency}
          style={{ fontSize: 12, color: 'var(--sf-text-secondary)' }}
        >
          ≈ {formatMoney(indicativeEstimate.converted, effectiveLocale)} (Indicative estimate •{' '}
          {indicativeEstimate.rateDirectionLabel} • {indicativeEstimate.provenanceTag} • Payable in{' '}
          {price.currency})
        </div>
      ) : null}
    </div>
  );
}
