import React, { useEffect, useMemo, useState } from 'react';
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import {
  Activity,
  AppWindow,
  Boxes,
  CheckCircle2,
  FolderTree,
  Globe2,
  Languages,
  LayoutDashboard,
  LogOut,
  Mail,
  Menu,
  Package,
  Palette,
  Percent,
  Receipt,
  RefreshCw,
  RotateCcw,
  Search,
  Settings,
  ShieldCheck,
  ShoppingCart,
  Tag,
  Truck,
  Users,
  Webhook,
  X,
} from 'lucide-react';
import { useAuth } from '../features/auth/AuthContext';
import {
  canAccessPlatformReadiness,
  hasPermission,
  stepUpRemainingMinutes,
  type AdminPermission,
} from '../lib/permissions';
import { CommandSearchModal, type QuickNavEntry } from '../components/CommandSearchModal';
import { StepUpMfaModal } from '../components/StepUpMfaModal';
import { Badge } from '../components/ui';

interface NavItem {
  readonly label: string;
  readonly path: string;
  readonly icon: React.ReactNode;
  readonly permission?: AdminPermission | readonly AdminPermission[];
  readonly requirePlatformReadiness?: boolean;
}

interface NavGroup {
  readonly label: string;
  readonly items: readonly NavItem[];
}

const NAV_GROUPS: readonly NavGroup[] = [
  {
    label: 'Home',
    items: [
      { label: 'Overview', path: '/', icon: <LayoutDashboard size={17} aria-hidden="true" />, permission: 'store.read' },
      { label: 'Setup Guide', path: '/onboarding', icon: <CheckCircle2 size={17} aria-hidden="true" />, permission: 'store.read' },
    ],
  },
  {
    label: 'Sales',
    items: [
      { label: 'Orders', path: '/orders', icon: <ShoppingCart size={17} aria-hidden="true" />, permission: 'orders.read' },
      { label: 'Customers', path: '/customers', icon: <Users size={17} aria-hidden="true" />, permission: 'customers.read' },
    ],
  },
  {
    label: 'Catalog',
    items: [
      { label: 'Products', path: '/products', icon: <Package size={17} aria-hidden="true" />, permission: 'catalog.read' },
      { label: 'Categories', path: '/categories', icon: <FolderTree size={17} aria-hidden="true" />, permission: 'catalog.read' },
      { label: 'Inventory', path: '/inventory', icon: <Boxes size={17} aria-hidden="true" />, permission: 'inventory.read' },
    ],
  },
  {
    label: 'Marketing',
    items: [
      { label: 'Pricing', path: '/pricing', icon: <Tag size={17} aria-hidden="true" />, permission: ['catalog.read', 'pricing.write'] },
      { label: 'Promotions', path: '/promotions', icon: <Percent size={17} aria-hidden="true" />, permission: ['catalog.read', 'promotions.write'] },
    ],
  },
  {
    label: 'Operations',
    items: [
      { label: 'Fulfillment', path: '/fulfillment', icon: <Truck size={17} aria-hidden="true" />, permission: ['orders.read', 'fulfillments.write'] },
      { label: 'Returns', path: '/returns', icon: <RotateCcw size={17} aria-hidden="true" />, permission: ['orders.read', 'returns.write'] },
      { label: 'Community v1.1', path: '/operations/v1-1', icon: <Truck size={17} aria-hidden="true" />, permission: 'store.read' },
      { label: 'Enterprise v2.0', path: '/enterprise/v2-0', icon: <Truck size={17} aria-hidden="true" />, permission: 'store.read' },
    ],
  },
  {
    label: 'Sales Channels',
    items: [
      { label: 'Themes', path: '/themes', icon: <Palette size={17} aria-hidden="true" />, permission: 'store.read' },
    ],
  },
  {
    label: 'Apps & Integrations',
    items: [
      { label: 'Installed Apps', path: '/apps', icon: <AppWindow size={17} aria-hidden="true" />, permission: 'apps.manage' },
      { label: 'Webhooks', path: '/webhooks', icon: <Webhook size={17} aria-hidden="true" />, permission: 'webhooks.read' },
    ],
  },
  {
    label: 'Settings',
    items: [
      { label: 'Store Settings', path: '/settings/store', icon: <Settings size={17} aria-hidden="true" />, permission: 'store.read' },
      { label: 'Email Notifications', path: '/settings/notifications', icon: <Mail size={17} aria-hidden="true" />, permission: 'store.read' },
      { label: 'Markets', path: '/settings/markets', icon: <Globe2 size={17} aria-hidden="true" />, permission: 'store.read' },
      { label: 'Localization', path: '/settings/localization', icon: <Languages size={17} aria-hidden="true" />, permission: ['store.read', 'catalog.read'] },
      { label: 'FX & Currency', path: '/settings/fx', icon: <RefreshCw size={17} aria-hidden="true" />, permission: ['store.read', 'pricing.write'] },
      { label: 'Shipping', path: '/settings/shipping', icon: <Truck size={17} aria-hidden="true" />, permission: 'catalog.read' },
      { label: 'Taxes', path: '/settings/taxes', icon: <Receipt size={17} aria-hidden="true" />, permission: 'catalog.read' },
      { label: 'Tax & Payments', path: '/settings/tax-payments', icon: <ShieldCheck size={17} aria-hidden="true" />, permission: 'store.read' },
      { label: 'Privacy & Data', path: '/settings/privacy', icon: <ShieldCheck size={17} aria-hidden="true" />, permission: ['customers.read', 'store.read'] },
      { label: 'Global Readiness', path: '/settings/readiness', icon: <ShieldCheck size={17} aria-hidden="true" />, requirePlatformReadiness: true },
      { label: 'Activity Log', path: '/activity', icon: <Activity size={17} aria-hidden="true" />, permission: 'audit.read' },
    ],
  },
];

export const AdminShell: React.FC = () => {
  const { user, isStepUpActive, ensureStepUp, logout } = useAuth();
  const location = useLocation();
  const navigate = useNavigate();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [cmdOpen, setCmdOpen] = useState(false);

  const visibleGroups = useMemo(() => {
    const perms = user?.permissions ?? [];
    return NAV_GROUPS.map((g) => ({
      ...g,
      items: g.items.filter((item) =>
        item.requirePlatformReadiness
          ? canAccessPlatformReadiness(user)
          : hasPermission(perms, item.permission)
      ),
    })).filter((g) => g.items.length > 0);
  }, [user]);

  const quickEntries = useMemo<QuickNavEntry[]>(
    () =>
      visibleGroups.flatMap((g) =>
        g.items.map((item) => ({
          label: item.label,
          group: g.label,
          path: item.path,
        }))
      ),
    [visibleGroups]
  );

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCmdOpen((v) => !v);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  useEffect(() => {
    setSidebarOpen(false);
  }, [location.pathname]);

  const breadcrumb = useMemo(() => {
    const parts = location.pathname.split('/').filter(Boolean);
    if (parts.length === 0) return 'Overview';
    return parts.map((p) => p.charAt(0).toUpperCase() + p.slice(1)).join(' / ');
  }, [location.pathname]);

  const stepUpMins = stepUpRemainingMinutes(user?.step_up_verified_until);

  return (
    <div className="admin-shell">
      <a href="#main-content" className="skip-link">
        Skip to main content
      </a>

      <div
        className={`sidebar-overlay ${sidebarOpen ? 'open' : ''}`}
        onClick={() => setSidebarOpen(false)}
        aria-hidden="true"
      />

      <aside className={`admin-sidebar ${sidebarOpen ? 'open' : ''}`} aria-label="Merchant Admin Navigation">
        <div className="sidebar-brand">
          <div className="brand-mark">
            <span className="brand-dot" aria-hidden="true">
              F
            </span>
            <span>FERQORA</span>
          </div>
          <button
            type="button"
            className="btn btn-ghost btn-sm mobile-menu-btn"
            aria-label="Close navigation menu"
            onClick={() => setSidebarOpen(false)}
          >
            <X size={18} aria-hidden="true" />
          </button>
        </div>

        {user && (
          <div className="sidebar-store-pill">
            <div className="sidebar-store-name">{user.store_name}</div>
            <div className="sidebar-store-meta mono">
              {user.store_slug} &bull; {user.store_currency}
            </div>
          </div>
        )}

        <nav className="sidebar-nav" aria-label="Primary sections">
          {visibleGroups.map((group) => (
            <div key={group.label}>
              <div className="nav-group-label">{group.label}</div>
              <ul className="nav-list">
                {group.items.map((item) => (
                  <li key={item.path}>
                    <NavLink
                      to={item.path}
                      end={item.path === '/'}
                      className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}
                    >
                      {item.icon}
                      <span>{item.label}</span>
                    </NavLink>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </nav>
      </aside>

      <div className="admin-main-col">
        <header className="admin-topbar">
          <div className="topbar-left">
            <button
              type="button"
              className="btn btn-secondary btn-sm mobile-menu-btn"
              aria-label="Open navigation menu"
              onClick={() => setSidebarOpen(true)}
            >
              <Menu size={18} aria-hidden="true" />
            </button>
            <nav className="breadcrumbs" aria-label="Breadcrumb">
              <span>Admin</span>
              <span aria-hidden="true">/</span>
              <strong style={{ color: 'var(--text-primary)' }}>{breadcrumb}</strong>
            </nav>
          </div>

          <div className="topbar-right">
            <button
              type="button"
              className="search-trigger"
              onClick={() => setCmdOpen(true)}
              aria-label="Open quick navigation search"
            >
              <span className="row" style={{ gap: 6 }}>
                <Search size={14} aria-hidden="true" />
                <span>Jump to...</span>
              </span>
              <span className="kbd">Ctrl K</span>
            </button>

            {isStepUpActive ? (
              <Badge variant="success">
                <ShieldCheck size={13} aria-hidden="true" />
                Step-Up {stepUpMins}m
              </Badge>
            ) : (
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => void ensureStepUp('privileged administrative actions')}
              >
                <RefreshCw size={14} aria-hidden="true" />
                Step-Up MFA
              </button>
            )}

            {user && (
              <div className="row" style={{ gap: 8 }}>
                <div className="topbar-user-meta" style={{ textAlign: 'right', lineHeight: 1.25 }}>
                  <div style={{ fontSize: '0.8rem', fontWeight: 600 }}>{user.full_name}</div>
                  <div style={{ fontSize: '0.72rem', color: 'var(--text-secondary)' }}>
                    {user.role_slug}
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  aria-label="Sign out"
                  title="Sign out"
                  onClick={async () => {
                    await logout();
                    navigate('/login', { replace: true });
                  }}
                >
                  <LogOut size={16} aria-hidden="true" />
                </button>
              </div>
            )}
          </div>
        </header>

        <main id="main-content" className="admin-content">
          <Outlet />
        </main>
      </div>

      <CommandSearchModal open={cmdOpen} onClose={() => setCmdOpen(false)} entries={quickEntries} />
      <StepUpMfaModal />
    </div>
  );
};
