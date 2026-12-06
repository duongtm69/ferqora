import React from 'react';
import { Minus, Plus } from 'lucide-react';

export function QuantitySelector({
  value,
  min = 1,
  max = 99,
  disabled = false,
  label = 'Quantity',
  onChange,
}: {
  readonly value: number;
  readonly min?: number;
  readonly max?: number;
  readonly disabled?: boolean;
  readonly label?: string;
  readonly onChange: (next: number) => void;
}): React.JSX.Element {
  return (
    <div className="sf-qty-control" role="group" aria-label={label}>
      <button
        type="button"
        aria-label={`Decrease ${label.toLowerCase()}`}
        disabled={disabled || value <= min}
        onClick={() => onChange(Math.max(min, value - 1))}
      >
        <Minus size={15} aria-hidden="true" />
      </button>
      <span aria-live="polite" data-testid="quantity-value">
        {value}
      </span>
      <button
        type="button"
        aria-label={`Increase ${label.toLowerCase()}`}
        disabled={disabled || value >= max}
        onClick={() => onChange(Math.min(max, value + 1))}
      >
        <Plus size={15} aria-hidden="true" />
      </button>
    </div>
  );
}
