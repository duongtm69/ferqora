import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Eye, EyeOff, Lock, PackageSearch } from 'lucide-react';
import type { Order } from '@ferqora/sdk';
import { useStorefront } from '../features/theme/ThemeContext';
import { StatusBadge } from '../components/States';
import { formatMoney } from '../lib/money';
import { formatStorefrontError } from '../lib/sdk';
import { applySeoMetadata } from '../lib/seo';

function toneForPayment(status: string): 'success' | 'warning' | 'danger' | 'neutral' {
  if (status === 'paid' || status === 'captured') return 'success';
  if (status === 'failed' || status === 'cancelled') return 'danger';
  if (status === 'refunded' || status === 'partially_refunded') return 'neutral';
  return 'warning';
}

export default function GuestOrderLookupPage(): React.JSX.Element {
  const { client, config, theme } = useStorefront();

  const [orderNumber, setOrderNumber] = useState('');
  const [token, setToken] = useState('');
  const [showToken, setShowToken] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [order, setOrder] = useState<Order | null>(null);

  useEffect(() => {
    applySeoMetadata({
      title: `Guest Order Lookup — ${theme.brandName}`,
      description: 'Check your order, payment, and fulfillment status securely with your order number and single-order token.',
      canonicalPath: '/orders/lookup',
    });
  }, [theme.brandName]);

  const handleLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setOrder(null);
    const trimmedOrder = orderNumber.trim();
    const trimmedToken = token.trim();
    if (!trimmedOrder || !trimmedToken) {
      setError('Enter both your order number and your guest lookup token.');
      return;
    }

    setLoading(true);
    try {
      // Token is transmitted strictly via X-Ferqora-Guest-Order-Token header, never in the URL.
      const result = await client.lookupGuestOrder(trimmedOrder, trimmedToken);
      setOrder(result);
    } catch (err) {
      const formatted = formatStorefrontError(err);
      if (formatted.status === 404) {
        setError('Order not found or guest lookup token is invalid.');
      } else {
        setError(formatted.message);
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={{ maxWidth: 780, margin: '0 auto', display: 'flex', flexDirection: 'column', gap: 22 }}>
      <nav className="sf-breadcrumbs" aria-label="Breadcrumb">
        <Link to="/">Home</Link>
        <span aria-hidden="true">/</span>
        <span aria-current="page">Guest Order Lookup</span>
      </nav>

      <section className="sf-card">
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 10 }}>
          <PackageSearch size={24} color="var(--sf-brand-primary)" aria-hidden="true" />
          <h1 style={{ fontSize: 'clamp(22px, 3vw, 30px)' }}>Track Your Guest Order</h1>
        </div>
        <p style={{ margin: '0 0 18px', color: 'var(--sf-text-secondary)', fontSize: 14 }}>
          Enter the order number and one-time guest lookup token shown when your order was placed. Your token is sent
          via an encrypted HTTP header and is never exposed in page URLs.
        </p>

        <form onSubmit={(e) => void handleLookup(e)} className="sf-form-grid">
          <div className="sf-field">
            <label htmlFor="lookup-order-number">Order number *</label>
            <input
              id="lookup-order-number"
              name="order_number"
              type="text"
              required
              className="sf-input sf-mono"
              placeholder="FQ-10001"
              value={orderNumber}
              onChange={(e) => setOrderNumber(e.target.value)}
              autoComplete="off"
            />
          </div>

          <div className="sf-field">
            <label htmlFor="lookup-token">Guest lookup token *</label>
            <div style={{ display: 'flex', gap: 8 }}>
              <input
                id="lookup-token"
                name="guest_lookup_token"
                type={showToken ? 'text' : 'password'}
                required
                className="sf-input sf-mono"
                placeholder="Paste your one-time guest lookup token"
                value={token}
                onChange={(e) => setToken(e.target.value)}
                autoComplete="off"
              />
              <button
                type="button"
                className="sf-icon-btn"
                aria-label={showToken ? 'Hide token' : 'Show token'}
                onClick={() => setShowToken((v) => !v)}
              >
                {showToken ? <EyeOff size={17} /> : <Eye size={17} />}
              </button>
            </div>
          </div>

          {error ? (
            <div className="sf-alert sf-alert-error" role="alert" data-testid="lookup-error">
              {error}
            </div>
          ) : null}

          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
            <button
              type="submit"
              className="sf-btn sf-btn-primary"
              disabled={loading}
              data-testid="lookup-submit-btn"
            >
              <Lock size={15} aria-hidden="true" />
              {loading ? 'Looking up order...' : 'Look Up Order'}
            </button>
            <span style={{ fontSize: 12, color: 'var(--sf-text-secondary)' }}>
              Protected by per-order rate limiting · No email enumeration
            </span>
          </div>
        </form>
      </section>

      {order ? (
        <section className="sf-card" data-testid="lookup-order-result" aria-label="Order details">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 12, marginBottom: 16 }}>
            <div>
              <h2 style={{ fontSize: 20 }}>
                Order <span className="sf-mono">{order.order_number}</span>
              </h2>
              <p style={{ margin: '4px 0 0', fontSize: 13, color: 'var(--sf-text-secondary)' }}>
                Placed {new Date(order.placed_at).toLocaleString(config.defaultLocale)}
              </p>
            </div>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <StatusBadge label={`Order: ${order.order_status}`} tone="neutral" />
              <StatusBadge
                label={`Payment: ${order.payment_status}`}
                tone={toneForPayment(order.payment_status)}
              />
              <StatusBadge label={`Fulfillment: ${order.fulfillment_status}`} tone="brand" />
              {order.return_status !== 'none' ? (
                <StatusBadge label={`Return: ${order.return_status}`} tone="warning" />
              ) : null}
            </div>
          </div>

          <div style={{ borderTop: '1px solid var(--sf-border-subtle)', paddingTop: 14, marginBottom: 16 }}>
            <h3 style={{ fontSize: 15, marginBottom: 10 }}>Items</h3>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {order.lines.map((line) => (
                <div
                  key={line.id}
                  style={{ display: 'flex', justifyContent: 'space-between', gap: 12, fontSize: 14 }}
                >
                  <div>
                    <strong style={{ display: 'block' }}>{line.name_snapshot}</strong>
                    <span style={{ fontSize: 12, color: 'var(--sf-text-secondary)' }}>
                      SKU <span className="sf-mono">{line.sku_snapshot}</span> · Qty {line.quantity}
                    </span>
                  </div>
                  <span className="sf-tabular" style={{ fontWeight: 600 }}>
                    {formatMoney(line.total_amount, config.defaultLocale)}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div style={{ borderTop: '1px solid var(--sf-border-subtle)', paddingTop: 12 }}>
            <div className="sf-summary-row">
              <span>Subtotal</span>
              <span className="sf-tabular">{formatMoney(order.subtotal, config.defaultLocale)}</span>
            </div>
            {order.discount_total.amount_minor > 0 ? (
              <div className="sf-summary-row" style={{ color: 'var(--sf-success-text)' }}>
                <span>Discounts</span>
                <span className="sf-tabular">-{formatMoney(order.discount_total, config.defaultLocale)}</span>
              </div>
            ) : null}
            <div className="sf-summary-row">
              <span>Shipping</span>
              <span className="sf-tabular">{formatMoney(order.shipping_total, config.defaultLocale)}</span>
            </div>
            <div className="sf-summary-row">
              <span>Tax</span>
              <span className="sf-tabular">{formatMoney(order.tax_total, config.defaultLocale)}</span>
            </div>
            <div className="sf-summary-row sf-summary-total">
              <span>Order Total</span>
              <span className="sf-tabular">{formatMoney(order.total, config.defaultLocale)}</span>
            </div>
          </div>
        </section>
      ) : null}
    </div>
  );
}
