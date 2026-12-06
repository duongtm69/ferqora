import React, { Suspense, lazy } from 'react';
import { BrowserRouter, Link, Route, Routes } from 'react-router-dom';
import { StorefrontProvider } from './features/theme/ThemeContext';
import { I18nProvider, useI18n } from './features/i18n/I18nContext';
import { FxProvider } from './features/fx/FxContext';
import { CartProvider } from './features/cart/CartContext';
import { StorefrontShell } from './components/StorefrontShell';
import { EmptyState } from './components/States';

const HomePage = lazy(() => import('./pages/HomePage'));
const CatalogPage = lazy(() => import('./pages/CatalogPage'));
const SearchPage = lazy(() => import('./pages/SearchPage'));
const ProductDetailPage = lazy(() => import('./pages/ProductDetailPage'));
const CartPage = lazy(() => import('./pages/CartPage'));
const CheckoutPage = lazy(() => import('./pages/CheckoutPage'));
const OrderConfirmationPage = lazy(() => import('./pages/OrderConfirmationPage'));
const GuestOrderLookupPage = lazy(() => import('./pages/GuestOrderLookupPage'));
const PrivacyPage = lazy(() => import('./pages/PrivacyPage'));

function RouteFallback(): React.JSX.Element {
  return (
    <div className="sf-card" aria-busy="true" aria-label="Loading page">
      <div className="sf-skeleton" style={{ height: 28, width: 220, marginBottom: 14 }} />
      <div className="sf-skeleton" style={{ height: 140, width: '100%' }} />
    </div>
  );
}

function NotFoundPage(): React.JSX.Element {
  const { t, localizePath } = useI18n();
  return (
    <EmptyState
      title={t('common.notFoundTitle')}
      description={t('common.notFoundDesc')}
      action={
        <Link to={localizePath('/')} className="sf-btn sf-btn-primary">
          {t('common.returnHome')}
        </Link>
      }
    />
  );
}

export function StorefrontRoutes(): React.JSX.Element {
  return (
    <Suspense fallback={<RouteFallback />}>
      <Routes>
        <Route element={<StorefrontShell />}>
          <Route index element={<HomePage />} />
          <Route path="/products" element={<CatalogPage />} />
          <Route path="/categories/:handle" element={<CatalogPage />} />
          <Route path="/search" element={<SearchPage />} />
          <Route path="/products/:handle" element={<ProductDetailPage />} />
          <Route path="/cart" element={<CartPage />} />
          <Route path="/checkout" element={<CheckoutPage />} />
          <Route path="/order-confirmation" element={<OrderConfirmationPage />} />
          <Route path="/orders/lookup" element={<GuestOrderLookupPage />} />
          <Route path="/privacy" element={<PrivacyPage />} />

          {/* Locale-prefixed routes (/:locale/...) without redirect loops */}
          <Route path="/:locale" element={<HomePage />} />
          <Route path="/:locale/products" element={<CatalogPage />} />
          <Route path="/:locale/categories/:handle" element={<CatalogPage />} />
          <Route path="/:locale/search" element={<SearchPage />} />
          <Route path="/:locale/products/:handle" element={<ProductDetailPage />} />
          <Route path="/:locale/cart" element={<CartPage />} />
          <Route path="/:locale/checkout" element={<CheckoutPage />} />
          <Route path="/:locale/order-confirmation" element={<OrderConfirmationPage />} />
          <Route path="/:locale/orders/lookup" element={<GuestOrderLookupPage />} />
          <Route path="/:locale/privacy" element={<PrivacyPage />} />

          <Route path="*" element={<NotFoundPage />} />
        </Route>
      </Routes>
    </Suspense>
  );
}

export default function App(): React.JSX.Element {
  return (
    <BrowserRouter>
      <StorefrontProvider>
        <I18nProvider>
          <FxProvider>
            <CartProvider>
              <StorefrontRoutes />
            </CartProvider>
          </FxProvider>
        </I18nProvider>
      </StorefrontProvider>
    </BrowserRouter>
  );
}
