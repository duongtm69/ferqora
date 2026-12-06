import React, { useEffect, useRef } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, ShoppingBag, X } from 'lucide-react';
import { useCart } from '../features/cart/CartContext';
import { useStorefront } from '../features/theme/ThemeContext';
import { formatMoney } from '../lib/money';
import { CartLineItem } from './CartLineItem';
import { PromotionCodeInput } from './PromotionCodeInput';

export function CartDrawer(): React.JSX.Element | null {
  const { config } = useStorefront();
  const {
    cart,
    drawerOpen,
    closeDrawer,
    mutating,
    error,
    clearError,
    itemCount,
    updateLineQuantity,
    removeLine,
    applyCoupon,
    removeCoupon,
  } = useCart();

  const closeBtnRef = useRef<HTMLButtonElement | null>(null);
  const closeDrawerRef = useRef(closeDrawer);
  closeDrawerRef.current = closeDrawer;

  useEffect(() => {
    if (!drawerOpen) return;
    closeBtnRef.current?.focus();
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        closeDrawerRef.current();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [drawerOpen]);

  if (!drawerOpen) return null;

  const hasLines = Boolean(cart && cart.lines.length > 0);

  return (
    <div
      className="sf-drawer-backdrop"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget) closeDrawer();
      }}
    >
      <aside
        className="sf-drawer-panel"
        role="dialog"
        aria-modal="true"
        aria-label="Shopping cart"
        data-testid="cart-drawer"
      >
        <div className="sf-drawer-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <ShoppingBag size={20} aria-hidden="true" />
            <h2 style={{ fontSize: 18 }}>Your Cart ({itemCount})</h2>
          </div>
          <button
            ref={closeBtnRef}
            type="button"
            className="sf-icon-btn"
            onClick={closeDrawer}
            aria-label="Close shopping cart"
          >
            <X size={18} aria-hidden="true" />
          </button>
        </div>

        <div className="sf-drawer-body">
          {error ? (
            <div className="sf-alert sf-alert-error" role="alert">
              <span style={{ flex: 1 }}>{error}</span>
              <button
                type="button"
                className="sf-btn sf-btn-ghost"
                style={{ minHeight: 28, padding: '2px 6px' }}
                onClick={clearError}
                aria-label="Dismiss error"
              >
                <X size={14} />
              </button>
            </div>
          ) : null}

          {!hasLines ? (
            <div className="sf-empty" style={{ marginTop: 12 }}>
              <ShoppingBag size={30} strokeWidth={1.6} aria-hidden="true" />
              <p style={{ margin: 0, fontWeight: 600 }}>Your cart is empty</p>
              <p style={{ margin: 0, fontSize: 13, color: 'var(--sf-text-secondary)' }}>
                Browse the catalog to add physical or digital items.
              </p>
              <Link to="/products" className="sf-btn sf-btn-primary" onClick={closeDrawer}>
                Explore products
              </Link>
            </div>
          ) : (
            <>
              {cart?.lines.map((line) => (
                <CartLineItem
                  key={line.id}
                  line={line}
                  locale={config.defaultLocale}
                  disabled={mutating}
                  onUpdateQty={(id, nextQty) => void updateLineQuantity(id, nextQty)}
                  onRemove={(id) => void removeLine(id)}
                  onNavigate={closeDrawer}
                />
              ))}

              <div style={{ marginTop: 4 }}>
                <PromotionCodeInput
                  appliedCode={cart?.coupon_code}
                  disabled={mutating}
                  onApply={applyCoupon}
                  onRemove={removeCoupon}
                />
              </div>
            </>
          )}
        </div>

        {hasLines && cart ? (
          <div className="sf-drawer-footer">
            <div>
              <div className="sf-summary-row">
                <span>Subtotal</span>
                <span className="sf-tabular" style={{ fontWeight: 600 }}>
                  {formatMoney(cart.subtotal, config.defaultLocale)}
                </span>
              </div>
              {cart.discount_total.amount_minor > 0 ? (
                <div className="sf-summary-row" style={{ color: 'var(--sf-success-text)' }}>
                  <span>Discounts</span>
                  <span className="sf-tabular" style={{ fontWeight: 600 }}>
                    -{formatMoney(cart.discount_total, config.defaultLocale)}
                  </span>
                </div>
              ) : null}
              <p style={{ margin: '4px 0 0', fontSize: 12, color: 'var(--sf-text-secondary)' }}>
                Authoritative shipping and tax are calculated on the next step.
              </p>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <Link
                to="/checkout"
                className="sf-btn sf-btn-primary sf-btn-full"
                onClick={closeDrawer}
                data-testid="drawer-checkout-link"
              >
                Proceed to Checkout
                <ArrowRight size={16} aria-hidden="true" />
              </Link>
              <Link
                to="/cart"
                className="sf-btn sf-btn-secondary sf-btn-full"
                onClick={closeDrawer}
              >
                View Full Cart
              </Link>
            </div>
          </div>
        ) : null}
      </aside>
    </div>
  );
}
