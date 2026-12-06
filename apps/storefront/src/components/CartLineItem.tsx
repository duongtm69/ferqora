import React from 'react';
import { Link } from 'react-router-dom';
import { Trash2 } from 'lucide-react';
import type { CartLine } from '@ferqora/sdk';
import { formatMoney } from '../lib/money';
import { QuantitySelector } from './QuantitySelector';

export function CartLineItem({
  line,
  locale = 'en-US',
  disabled = false,
  onUpdateQty,
  onRemove,
  onNavigate,
}: {
  readonly line: CartLine;
  readonly locale?: string;
  readonly disabled?: boolean;
  readonly onUpdateQty: (lineId: string, nextQty: number) => void;
  readonly onRemove: (lineId: string) => void;
  readonly onNavigate?: () => void;
}): React.JSX.Element {
  return (
    <div className="sf-cart-line" data-testid={`cart-line-${line.sku}`}>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 6, minWidth: 0, flex: 1 }}>
        <div>
          {line.product_handle ? (
            <Link
              to={`/products/${encodeURIComponent(line.product_handle)}`}
              onClick={onNavigate}
              style={{ fontWeight: 700, fontSize: 15 }}
            >
              {line.title}
            </Link>
          ) : (
            <strong style={{ fontSize: 15 }}>{line.title}</strong>
          )}
          <div style={{ fontSize: 12, color: 'var(--sf-text-secondary)', marginTop: 2 }}>
            SKU: <span className="sf-mono">{line.sku}</span>
            {line.requires_shipping === false ? ' · Digital delivery' : ''}
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <QuantitySelector
            value={line.quantity}
            min={1}
            max={99}
            disabled={disabled}
            label={`Quantity for ${line.title}`}
            onChange={(next) => onUpdateQty(line.id, next)}
          />
          <button
            type="button"
            className="sf-btn sf-btn-ghost"
            style={{ minHeight: 36, padding: '6px 10px', fontSize: 13 }}
            disabled={disabled}
            onClick={() => onRemove(line.id)}
            aria-label={`Remove ${line.title} from cart`}
          >
            <Trash2 size={14} aria-hidden="true" />
            Remove
          </button>
        </div>
      </div>

      <div style={{ textAlign: 'right', flexShrink: 0 }}>
        <div className="sf-tabular" style={{ fontWeight: 700, fontSize: 15 }}>
          {formatMoney(line.line_subtotal, locale)}
        </div>
        <div className="sf-tabular" style={{ fontSize: 12, color: 'var(--sf-text-secondary)' }}>
          {formatMoney(line.unit_price, locale)} each
        </div>
      </div>
    </div>
  );
}
