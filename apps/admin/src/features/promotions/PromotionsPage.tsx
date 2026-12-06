import React, { useCallback, useEffect, useState } from 'react';
import { Pause, Play, Plus } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { useToast } from '../../components/ToastContext';
import { createIdempotencyKey, extractApiError, type FormattedApiError } from '../../lib/sdk';
import { formatMoney, parseMoneyToMinor } from '../../lib/money';
import {
  Badge,
  ErrorBanner,
  LoadingSkeleton,
  Modal,
  PageHeader,
  ResponsiveTable,
  StatusBadge,
} from '../../components/ui';

interface PromotionRow {
  readonly id: string;
  readonly code: string;
  readonly name: string;
  readonly status: string;
  readonly discount_type: string;
  readonly discount_value: number;
  readonly currency?: string | null;
  readonly priority: number;
  readonly stacking_policy: string;
  readonly is_automatic: boolean;
  readonly min_subtotal_minor: number;
  readonly version?: number;
}

interface PromotionAdminWrapper {
  readonly promotion?: PromotionRow;
  readonly coupons?: readonly { readonly code: string; readonly redeemed_count?: number }[];
}

function unwrapPromotion(raw: PromotionAdminWrapper | PromotionRow): PromotionRow {
  if ('promotion' in raw && raw.promotion) {
    return raw.promotion;
  }
  return raw as PromotionRow;
}

export const PromotionsPage: React.FC = () => {
  const { client, user } = useAuth();
  const { pushToast } = useToast();
  const currency = user?.store_currency ?? 'USD';

  const [items, setItems] = useState<readonly PromotionRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<FormattedApiError | null>(null);
  const [open, setOpen] = useState(false);

  const [code, setCode] = useState('');
  const [name, setName] = useState('');
  const [discountType, setDiscountType] = useState('percentage_bps');
  const [discountValue, setDiscountValue] = useState('10');
  const [minSubtotal, setMinSubtotal] = useState('0');
  const [priority, setPriority] = useState('10');
  const [stacking, setStacking] = useState('combinable');
  const [isAutomatic, setIsAutomatic] = useState(false);
  const [saving, setSaving] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await client.adminListPromotions({ limit: 50 });
      const rawItems = (res.items as (PromotionAdminWrapper | PromotionRow)[] | undefined) ?? [];
      setItems(rawItems.map(unwrapPromotion));
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void load();
  }, [load]);

  const onCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      let rawVal = 0;
      if (discountType === 'percentage_bps') {
        const pct = Number.parseFloat(discountValue);
        if (Number.isNaN(pct) || pct <= 0 || pct > 100) {
          throw new Error('Percentage must be between 0.01 and 100');
        }
        rawVal = Math.round(pct * 100);
      } else if (discountType === 'fixed_amount_minor') {
        const minor = parseMoneyToMinor(discountValue, currency);
        if (minor === null || minor <= 0) {
          throw new Error('Fixed discount must be a positive monetary amount');
        }
        rawVal = minor;
      }

      const minSubMinor = parseMoneyToMinor(minSubtotal || '0', currency) ?? 0;

      await client.adminCreatePromotion(createIdempotencyKey('promo'), {
        code: code.trim().toUpperCase(),
        name: name.trim(),
        status: 'active',
        priority: Number.parseInt(priority || '0', 10) || 0,
        stacking_policy: stacking,
        is_automatic: isAutomatic,
        discount_type: discountType,
        discount_value: rawVal,
        currency: discountType === 'fixed_amount_minor' ? currency : null,
        min_subtotal_minor: minSubMinor,
        min_quantity: 1,
      });
      setOpen(false);
      setCode('');
      setName('');
      pushToast('Promotion created.', 'success');
      await load();
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setSaving(false);
    }
  };

  const toggleStatus = async (p: PromotionRow) => {
    setError(null);
    const nextStatus = p.status === 'active' ? 'paused' : 'active';
    try {
      await client.adminUpdatePromotion(p.id, {
        status: nextStatus,
        expected_version: p.version ?? 1,
      });
      pushToast(`Promotion "${p.code}" is now ${nextStatus}.`, 'success');
      await load();
    } catch (err) {
      setError(extractApiError(err));
    }
  };

  const formatBenefit = (p: PromotionRow): string => {
    if (p.discount_type === 'percentage_bps') {
      return `${(p.discount_value / 100).toFixed(2).replace(/\.00$/, '')}% off`;
    }
    if (p.discount_type === 'fixed_amount_minor') {
      return `${formatMoney(p.discount_value, p.currency ?? currency)} off`;
    }
    return 'Free Shipping';
  };

  return (
    <div className="stack-lg">
      <PageHeader
        title="Promotions & Coupons"
        subtitle="Configure server-evaluated discounts, coupon codes, stacking policies, and usage eligibility."
        actions={
          <button type="button" className="btn btn-primary btn-sm" onClick={() => setOpen(true)}>
            <Plus size={14} aria-hidden="true" />
            New Promotion
          </button>
        }
      />

      <ErrorBanner error={error} onRetry={() => void load()} />

      <div className="card">
        {loading ? (
          <LoadingSkeleton rows={4} />
        ) : (
          <ResponsiveTable
            rows={items}
            rowKey={(p) => p.id}
            emptyTitle="No promotions configured"
            emptyDescription="Create percentage, fixed-amount, or free-shipping promotions evaluated authoritatively at checkout."
            columns={[
              {
                key: 'code',
                header: 'Code & Name',
                render: (p) => (
                  <div>
                    <div className="mono" style={{ fontWeight: 700 }}>
                      {p.code}
                    </div>
                    <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>{p.name}</div>
                  </div>
                ),
              },
              { key: 'benefit', header: 'Benefit', render: (p) => <span className="num">{formatBenefit(p)}</span> },
              {
                key: 'stack',
                header: 'Policy',
                render: (p) => (
                  <div className="row">
                    <Badge variant="neutral">{p.stacking_policy}</Badge>
                    {p.is_automatic && <Badge variant="success">Auto</Badge>}
                  </div>
                ),
              },
              { key: 'prio', header: 'Priority', render: (p) => <span className="num">{p.priority}</span> },
              { key: 'status', header: 'Status', render: (p) => <StatusBadge status={p.status} /> },
              {
                key: 'actions',
                header: 'Action',
                align: 'right',
                render: (p) => (
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => void toggleStatus(p)}
                  >
                    {p.status === 'active' ? (
                      <>
                        <Pause size={13} aria-hidden="true" /> Pause
                      </>
                    ) : (
                      <>
                        <Play size={13} aria-hidden="true" /> Activate
                      </>
                    )}
                  </button>
                ),
              },
            ]}
          />
        )}
      </div>

      <Modal open={open} title="Create Promotion / Coupon" onClose={() => setOpen(false)}>
        <form className="stack-md" onSubmit={onCreate}>
          <div className="grid-2">
            <div className="field">
              <label className="field-label" htmlFor="promo-code">
                Coupon Code
              </label>
              <input
                id="promo-code"
                className="input mono"
                value={code}
                onChange={(e) => setCode(e.target.value)}
                placeholder="WELCOME10"
                required
              />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="promo-name">
                Campaign Name
              </label>
              <input
                id="promo-name"
                className="input"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Welcome 10% Off"
                required
              />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="promo-type">
                Discount Type
              </label>
              <select
                id="promo-type"
                className="select"
                value={discountType}
                onChange={(e) => setDiscountType(e.target.value)}
              >
                <option value="percentage_bps">Percentage (%)</option>
                <option value="fixed_amount_minor">Fixed Amount ({currency})</option>
                <option value="free_shipping">Free Shipping</option>
              </select>
            </div>
            {discountType !== 'free_shipping' && (
              <div className="field">
                <label className="field-label" htmlFor="promo-val">
                  {discountType === 'percentage_bps' ? 'Percentage (%)' : `Amount (${currency})`}
                </label>
                <input
                  id="promo-val"
                  className="input mono"
                  value={discountValue}
                  onChange={(e) => setDiscountValue(e.target.value)}
                  required
                />
              </div>
            )}
            <div className="field">
              <label className="field-label" htmlFor="promo-min">
                Minimum Subtotal ({currency})
              </label>
              <input
                id="promo-min"
                className="input mono"
                value={minSubtotal}
                onChange={(e) => setMinSubtotal(e.target.value)}
              />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="promo-stack">
                Stacking Policy
              </label>
              <select
                id="promo-stack"
                className="select"
                value={stacking}
                onChange={(e) => setStacking(e.target.value)}
              >
                <option value="combinable">Combinable</option>
                <option value="exclusive">Exclusive</option>
              </select>
            </div>
            <div className="field">
              <label className="field-label" htmlFor="promo-prio">
                Priority
              </label>
              <input
                id="promo-prio"
                type="number"
                className="input mono"
                value={priority}
                onChange={(e) => setPriority(e.target.value)}
              />
            </div>
          </div>
          <label className="row">
            <input
              type="checkbox"
              checked={isAutomatic}
              onChange={(e) => setIsAutomatic(e.target.checked)}
            />
            <span>Apply automatically when eligible</span>
          </label>
          <div className="row" style={{ justifyContent: 'flex-end' }}>
            <button type="button" className="btn btn-secondary" onClick={() => setOpen(false)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={saving}>
              {saving ? 'Creating...' : 'Create Promotion'}
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
};
