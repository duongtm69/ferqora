import React, { Suspense, lazy } from 'react';
import { Link, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { ShieldOff } from 'lucide-react';
import { useAuth } from '../features/auth/AuthContext';
import {
  canAccessPlatformReadiness,
  hasPermission,
  type AdminPermission,
} from '../lib/permissions';
import { AdminShell } from '../layouts/AdminShell';
import { LoginPage } from '../features/auth/LoginPage';
import { LoadingSkeleton, PageHeader } from '../components/ui';

// Route-level code splitting for optimal initial bundle size (P4-03-15)
const OverviewPage = lazy(() =>
  import('../features/dashboard/OverviewPage').then((m) => ({ default: m.OverviewPage }))
);
const StoreSettingsPage = lazy(() =>
  import('../features/store/StoreSettingsPage').then((m) => ({ default: m.StoreSettingsPage }))
);
const MarketsPage = lazy(() =>
  import('../features/markets/MarketsPage').then((m) => ({ default: m.MarketsPage }))
);
const ProductsListPage = lazy(() =>
  import('../features/catalog/ProductsListPage').then((m) => ({ default: m.ProductsListPage }))
);
const ProductEditorPage = lazy(() =>
  import('../features/catalog/ProductEditorPage').then((m) => ({ default: m.ProductEditorPage }))
);
const CategoriesPage = lazy(() =>
  import('../features/catalog/CategoriesPage').then((m) => ({ default: m.CategoriesPage }))
);
const PricingPage = lazy(() =>
  import('../features/pricing/PricingPage').then((m) => ({ default: m.PricingPage }))
);
const PromotionsPage = lazy(() =>
  import('../features/promotions/PromotionsPage').then((m) => ({ default: m.PromotionsPage }))
);
const OrdersListPage = lazy(() =>
  import('../features/orders/OrdersListPage').then((m) => ({ default: m.OrdersListPage }))
);
const OrderDetailPage = lazy(() =>
  import('../features/orders/OrderDetailPage').then((m) => ({ default: m.OrderDetailPage }))
);
const InventoryPage = lazy(() =>
  import('../features/inventory/InventoryPage').then((m) => ({ default: m.InventoryPage }))
);
const FulfillmentPage = lazy(() =>
  import('../features/fulfillment/FulfillmentPage').then((m) => ({ default: m.FulfillmentPage }))
);
const ReturnsPage = lazy(() =>
  import('../features/returns/ReturnsPage').then((m) => ({ default: m.ReturnsPage }))
);
const ShippingPage = lazy(() =>
  import('../features/shipping/ShippingPage').then((m) => ({ default: m.ShippingPage }))
);
const TaxPage = lazy(() =>
  import('../features/tax/TaxPage').then((m) => ({ default: m.TaxPage }))
);
const TaxPaymentsPage = lazy(() =>
  import('../features/tax-payments/TaxPaymentsPage').then((m) => ({ default: m.TaxPaymentsPage }))
);
const PrivacyGovernancePage = lazy(() =>
  import('../features/privacy/PrivacyGovernancePage').then((m) => ({
    default: m.PrivacyGovernancePage,
  }))
);
const LocalizationPage = lazy(() =>
  import('../features/localization/LocalizationPage').then((m) => ({
    default: m.LocalizationPage,
  }))
);
const FxCurrencyPage = lazy(() =>
  import('../features/fx/FxCurrencyPage').then((m) => ({
    default: m.FxCurrencyPage,
  }))
);
const GlobalReadinessPage = lazy(() =>
  import('../features/readiness/GlobalReadinessPage').then((m) => ({
    default: m.GlobalReadinessPage,
  }))
);
const ThemesPage = lazy(() =>
  import('../features/themes/ThemesPage').then((m) => ({ default: m.ThemesPage }))
);
const AppsPage = lazy(() =>
  import('../features/apps/AppsPage').then((m) => ({ default: m.AppsPage }))
);
const WebhooksPage = lazy(() =>
  import('../features/webhooks/WebhooksPage').then((m) => ({ default: m.WebhooksPage }))
);
const CustomersPage = lazy(() =>
  import('../features/customers/CustomersPage').then((m) => ({ default: m.CustomersPage }))
);
const ActivityLogPage = lazy(() =>
  import('../features/activity/ActivityLogPage').then((m) => ({ default: m.ActivityLogPage }))
);
const NotificationsPage = lazy(() =>
  import('../features/notifications/NotificationsPage').then((m) => ({
    default: m.NotificationsPage,
  }))
);
const OnboardingWizardPage = lazy(() =>
  import('../features/onboarding/OnboardingWizardPage').then((m) => ({
    default: m.OnboardingWizardPage,
  }))
);
const Wave2WorkspacePage = lazy(() =>
  import('../features/wave2/Wave2WorkspacePage').then((m) => ({
    default: m.Wave2WorkspacePage,
  }))
);
const Wave3EnterprisePage = lazy(() =>
  import('../features/wave3/Wave3EnterprisePage').then((m) => ({
    default: m.Wave3EnterprisePage,
  }))
);

const RequireAuth: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user, loading } = useAuth();
  const location = useLocation();

  if (loading) {
    return (
      <div className="auth-page">
        <div className="auth-card">
          <LoadingSkeleton rows={4} />
        </div>
      </div>
    );
  }
  if (!user || !user.mfa_verified) {
    return <Navigate to="/login" state={{ from: location.pathname }} replace />;
  }
  return <>{children}</>;
};

const RequirePermission: React.FC<{
  permission: AdminPermission | readonly AdminPermission[];
  children: React.ReactNode;
}> = ({ permission, children }) => {
  const { user } = useAuth();
  if (!hasPermission(user?.permissions, permission)) {
    return (
      <div className="card stack-md" role="alert">
        <div className="row">
          <ShieldOff size={22} color="var(--status-danger-solid)" aria-hidden="true" />
          <h1 style={{ fontSize: '1.25rem' }}>Insufficient Permission</h1>
        </div>
        <p style={{ color: 'var(--text-secondary)' }}>
          Your staff role (<code className="mono">{user?.role_slug ?? 'unknown'}</code>) does not
          include the required scope (
          <code className="mono">
            {Array.isArray(permission) ? permission.join(' or ') : permission}
          </code>
          ) to access this area. Backend RBAC remains authoritative.
        </p>
        <div>
          <Link to="/" className="btn btn-primary btn-sm">
            Return to Overview
          </Link>
        </div>
      </div>
    );
  }
  return <>{children}</>;
};

const RequirePlatformReadiness: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user } = useAuth();
  if (!canAccessPlatformReadiness(user)) {
    return (
      <div className="card stack-md" role="alert" data-testid="platform-readiness-unauthorized">
        <div className="row">
          <ShieldOff size={22} color="var(--status-danger-solid)" aria-hidden="true" />
          <h1 style={{ fontSize: '1.25rem' }}>Platform Governance Authority Required</h1>
        </div>
        <p style={{ color: 'var(--text-secondary)' }}>
          The Global Market Readiness Hub is restricted to MFA-verified platform administrators with
          both <code className="mono">audit.read</code> and <code className="mono">store.manage</code>{' '}
          permissions (<code className="mono">is_platform_admin = true</code>). Your session role (
          <code className="mono">{user?.role_slug ?? 'unknown'}</code>) does not have platform
          governance read authority. Backend RBAC remains authoritative.
        </p>
        <div>
          <Link to="/" className="btn btn-primary btn-sm">
            Return to Overview
          </Link>
        </div>
      </div>
    );
  }
  return <>{children}</>;
};

const NotFoundPage: React.FC = () => (
  <div className="stack-md">
    <PageHeader title="Page Not Found" subtitle="The requested admin route does not exist." />
    <div>
      <Link to="/" className="btn btn-primary btn-sm">
        Go to Dashboard Overview
      </Link>
    </div>
  </div>
);

export const AppRouter: React.FC = () => (
  <Routes>
    <Route path="/login" element={<LoginPage />} />
    <Route
      path="/"
      element={
        <RequireAuth>
          <AdminShell />
        </RequireAuth>
      }
    >
      <Route
        index
        element={
          <Suspense fallback={<LoadingSkeleton rows={6} />}>
            <RequirePermission permission="store.read">
              <OverviewPage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route
        path="onboarding"
        element={
          <Suspense fallback={<LoadingSkeleton rows={5} />}>
            <RequirePermission permission="store.read">
              <OnboardingWizardPage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route
        path="orders"
        element={
          <Suspense fallback={<LoadingSkeleton rows={5} />}>
            <RequirePermission permission="orders.read">
              <OrdersListPage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route
        path="orders/:orderId"
        element={
          <Suspense fallback={<LoadingSkeleton rows={6} />}>
            <RequirePermission permission="orders.read">
              <OrderDetailPage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route
        path="customers"
        element={
          <Suspense fallback={<LoadingSkeleton rows={5} />}>
            <RequirePermission permission="customers.read">
              <CustomersPage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route
        path="products"
        element={
          <Suspense fallback={<LoadingSkeleton rows={5} />}>
            <RequirePermission permission="catalog.read">
              <ProductsListPage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route
        path="products/new"
        element={
          <Suspense fallback={<LoadingSkeleton rows={6} />}>
            <RequirePermission permission="catalog.write">
              <ProductEditorPage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route
        path="products/:productId"
        element={
          <Suspense fallback={<LoadingSkeleton rows={6} />}>
            <RequirePermission permission="catalog.read">
              <ProductEditorPage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route
        path="categories"
        element={
          <Suspense fallback={<LoadingSkeleton rows={4} />}>
            <RequirePermission permission="catalog.read">
              <CategoriesPage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route
        path="inventory"
        element={
          <Suspense fallback={<LoadingSkeleton rows={5} />}>
            <RequirePermission permission="inventory.read">
              <InventoryPage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route
        path="pricing"
        element={
          <Suspense fallback={<LoadingSkeleton rows={5} />}>
            <RequirePermission permission={['catalog.read', 'pricing.write']}>
              <PricingPage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route
        path="promotions"
        element={
          <Suspense fallback={<LoadingSkeleton rows={4} />}>
            <RequirePermission permission={['catalog.read', 'promotions.write']}>
              <PromotionsPage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route
        path="fulfillment"
        element={
          <Suspense fallback={<LoadingSkeleton rows={4} />}>
            <RequirePermission permission={['orders.read', 'fulfillments.write']}>
              <FulfillmentPage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route
        path="returns"
        element={
          <Suspense fallback={<LoadingSkeleton rows={4} />}>
            <RequirePermission permission={['orders.read', 'returns.write']}>
              <ReturnsPage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route
        path="themes"
        element={
          <Suspense fallback={<LoadingSkeleton rows={5} />}>
            <RequirePermission permission="store.read">
              <ThemesPage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route
        path="operations/v1-1"
        element={
          <Suspense fallback={<LoadingSkeleton rows={4} />}>
            <RequirePermission permission="store.read">
              <Wave2WorkspacePage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route
        path="enterprise/v2-0"
        element={
          <Suspense fallback={<LoadingSkeleton rows={4} />}>
            <RequirePermission permission="store.read">
              <Wave3EnterprisePage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route
        path="apps"
        element={
          <Suspense fallback={<LoadingSkeleton rows={4} />}>
            <RequirePermission permission="apps.manage">
              <AppsPage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route
        path="webhooks"
        element={
          <Suspense fallback={<LoadingSkeleton rows={4} />}>
            <RequirePermission permission="webhooks.read">
              <WebhooksPage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route
        path="settings/store"
        element={
          <Suspense fallback={<LoadingSkeleton rows={5} />}>
            <RequirePermission permission="store.read">
              <StoreSettingsPage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route
        path="settings/notifications"
        element={
          <Suspense fallback={<LoadingSkeleton rows={5} />}>
            <RequirePermission permission="store.read">
              <NotificationsPage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route
        path="settings/markets"
        element={
          <Suspense fallback={<LoadingSkeleton rows={5} />}>
            <RequirePermission permission="store.read">
              <MarketsPage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route
        path="settings/shipping"
        element={
          <Suspense fallback={<LoadingSkeleton rows={4} />}>
            <RequirePermission permission="catalog.read">
              <ShippingPage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route
        path="settings/taxes"
        element={
          <Suspense fallback={<LoadingSkeleton rows={5} />}>
            <RequirePermission permission="catalog.read">
              <TaxPage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route
        path="settings/tax-payments"
        element={
          <Suspense fallback={<LoadingSkeleton rows={5} />}>
            <RequirePermission permission="store.read">
              <TaxPaymentsPage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route
        path="settings/privacy"
        element={
          <Suspense fallback={<LoadingSkeleton rows={5} />}>
            <RequirePermission permission={['customers.read', 'store.read']}>
              <PrivacyGovernancePage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route
        path="settings/localization"
        element={
          <Suspense fallback={<LoadingSkeleton rows={5} />}>
            <RequirePermission permission={['store.read', 'catalog.read']}>
              <LocalizationPage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route
        path="settings/fx"
        element={
          <Suspense fallback={<LoadingSkeleton rows={5} />}>
            <RequirePermission permission={['store.read', 'pricing.write']}>
              <FxCurrencyPage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route
        path="settings/readiness"
        element={
          <Suspense fallback={<LoadingSkeleton rows={6} />}>
            <RequirePlatformReadiness>
              <GlobalReadinessPage />
            </RequirePlatformReadiness>
          </Suspense>
        }
      />
      <Route
        path="activity"
        element={
          <Suspense fallback={<LoadingSkeleton rows={5} />}>
            <RequirePermission permission="audit.read">
              <ActivityLogPage />
            </RequirePermission>
          </Suspense>
        }
      />
      <Route path="*" element={<NotFoundPage />} />
    </Route>
  </Routes>
);
