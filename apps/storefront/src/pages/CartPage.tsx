import React, { useEffect } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, ShoppingBag } from 'lucide-react';
import { useCart } from '../features/cart/CartContext';
import { useStorefront } from '../features/theme/ThemeContext';
import { CartLineItem } from '../components/CartLineItem';
import { PromotionCodeInput } from '../components/PromotionCodeInput';
import { EmptyState } from '../components/States';
import { formatMoney } from '../lib/money';
import { applySeoMetadata } from '../lib/seo';

export default function CartPage(): React.JSX.Element {
  const { config, theme } = useStorefront();
  const {
    cart,
    loading,
    mutating,
    error,
    requiresShipping,
    updateLineQuantity,
    removeLine,
    applyCoupon,
    removeCoupon,
  } = useCart();

  useEffect(() => {
    applySeoMetadata({
      title: `Shopping Cart — ${theme.brandName}`,
      description: 'Review your items and promotion codes before checkout.',
      canonicalPath: '/cart',
    });
  }, [theme.brandName]);

  if (loading) {
    return (
      <div className="sf-card" aria-busy="true">
        <div className="sf-skeleton" style={{ height: 28, width: 220, marginBottom: 16 }} />
        <div className="sf-skeleton" style={{ height: 72, width: '100%' }} />
      </div>
    );
  }

  if (!cart || cart.lines.length === 0) {
    return (
      <div>
        <h1 style={{ fontSize: 'clamp(24px, 3vw, 32px)', marginBottom: 20 }}>Shopping Cart</h1>
        <EmptyState
          title="Your shopping cart is empty"
          description="Explore our catalog to discover physical goods and instant digital editions."
          action={
            <Link to="/products" className="sf-btn sf-btn-primary">
              <ShoppingBag size={16} aria-hidden="true" />
              Continue shopping
            </Link>
          }
        />
      </div>
    );
  }

  const netSubtotalMinor = Math.max(0, cart.subtotal.amount_minor - cart.discount_total.amount_minor);

  return (
    <div>
      <nav className="sf-breadcrumbs" aria-label="Breadcrumb">
        <Link to="/">Home</Link>
        <span aria-hidden="true">/</span>
        <span aria-current="page">Shopping Cart</span>
      </nav>

      <h1 style={{ fontSize: 'clamp(24px, 3vw, 32px)', marginBottom: 22 }}>Shopping Cart</h1>

      {error ? (
        <div className="sf-alert sf-alert-error" role="alert" style={{ marginBottom: 18 }}>
          {error}
        </div>
      ) : null}

      <div className="sf-split-layout">
        <section className="sf-card" aria-label="Cart items">
          <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            {cart.lines.map((line) => (
              <CartLineItem
                key={line.id}
                line={line}
                locale={config.defaultLocale}
                disabled={mutating}
                onUpdateQty={(id, nextQty) => void updateLineQuantity(id, nextQty)}
                onRemove={(id) => void removeLine(id)}
              />
            ))}
          </div>

          <div style={{ marginTop: 18, display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
            <Link to="/products" className="sf-btn sf-btn-secondary">
              Continue shopping
            </Link>
            <span className="sf-badge sf-badge-neutral">
              {requiresShipping ? 'Contains shippable items' : 'Digital-only cart · No shipping required'}
            </span>
          </div>
        </section>

        <aside className="sf-card" aria-label="Cart summary" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <h2 style={{ fontSize: 19 }}>Order Summary</h2>

          <PromotionCodeInput
            appliedCode={cart.coupon_code}
            disabled={mutating}
            onApply={applyCoupon}
            onRemove={removeCoupon}
          />

          <div>
            <div className="sf-summary-row">
              <span>Subtotal</span>
              <span className="sf-tabular" style={{ fontWeight: 600 }} data-testid="cart-subtotal">
                {formatMoney(cart.subtotal, config.defaultLocale)}
              </span>
            </div>
            {cart.discount_total.amount_minor > 0 ? (
              <div className="sf-summary-row" style={{ color: 'var(--sf-success-text)' }}>
                <span>Discount{cart.coupon_code ? ` (${cart.coupon_code})` : ''}</span>
                <span className="sf-tabular" style={{ fontWeight: 600 }} data-testid="cart-discount">
                  -{formatMoney(cart.discount_total, config.defaultLocale)}
                </span>
              </div>
            ) : null}
            <div className="sf-summary-row">
              <span>Shipping</span>
              <span style={{ color: 'var(--sf-text-secondary)' }}>
                {requiresShipping ? 'Calculated at checkout' : 'Free (Digital)'}
              </span>
            </div>
            <div className="sf-summary-row">
              <span>Taxes</span>
              <span style={{ color: 'var(--sf-text-secondary)' }}>Calculated at checkout</span>
            </div>
            <div className="sf-summary-row sf-summary-total">
              <span>Estimated Pre-Tax Total</span>
              <span className="sf-tabular" data-testid="cart-estimated-total">
                {formatMoney({ amount_minor: netSubtotalMinor, currency: cart.currency }, config.defaultLocale)}
              </span>
            </div>
          </div>

          <Link
            to="/checkout"
            className="sf-btn sf-btn-primary sf-btn-full"
            data-testid="cart-proceed-checkout"
          >
            Proceed to Checkout
            <ArrowRight size={16} aria-hidden="true" />
          </Link>
        </aside>
      </div>
    </div>
  );
}
