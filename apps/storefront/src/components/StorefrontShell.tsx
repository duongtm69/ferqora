import React, { useState } from 'react';
import { Link, NavLink, Outlet, useNavigate } from 'react-router-dom';
import { Globe, Menu, PackageSearch, Search, ShoppingBag, X } from 'lucide-react';
import { useStorefront } from '../features/theme/ThemeContext';
import { useI18n } from '../features/i18n/I18nContext';
import { useFx } from '../features/fx/FxContext';
import { useCart } from '../features/cart/CartContext';
import { CartDrawer } from './CartDrawer';

export function StorefrontShell(): React.JSX.Element {
  const { theme, categories } = useStorefront();
  const {
    locale,
    direction,
    localeOptions,
    languageSwitcherEnabled,
    setLocale,
    t,
    localizePath,
  } = useI18n();
  const {
    baseCurrency,
    displayCurrency,
    displayConversionEnabled,
    allowedDisplayCurrencies,
    setDisplayCurrency,
  } = useFx();
  const { itemCount, openDrawer } = useCart();
  const navigate = useNavigate();
  const [searchInput, setSearchInput] = useState('');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const q = searchInput.trim();
    setMobileMenuOpen(false);
    navigate(localizePath(q ? `/search?q=${encodeURIComponent(q)}` : '/search'));
  };

  const brandInitial = (theme.brandName.trim()[0] ?? 'F').toUpperCase();

  return (
    <div dir={direction} data-locale={locale}>
      <a href="#main-content" className="sf-skip-link">
        {t('nav.skip')}
      </a>

      {theme.announcement.enabled ? (
        <div className="sf-announcement" role="region" aria-label="Store announcement">
          {theme.announcement.text}
        </div>
      ) : null}

      <header className="sf-header">
        <div className="sf-container sf-header-inner">
          <div className="sf-header-left">
            <button
              type="button"
              className="sf-icon-btn sf-menu-toggle"
              aria-label={mobileMenuOpen ? 'Close menu' : 'Open menu'}
              aria-expanded={mobileMenuOpen}
              onClick={() => setMobileMenuOpen((v) => !v)}
            >
              {mobileMenuOpen ? <X size={18} aria-hidden="true" /> : <Menu size={18} aria-hidden="true" />}
            </button>

            <Link to={localizePath('/')} className="sf-brand" aria-label={`${theme.brandName} Home`}>
              <span className="sf-brand-mark" aria-hidden="true">
                {brandInitial}
              </span>
              <span>{theme.brandName}</span>
            </Link>

            <nav className="sf-nav-desktop" aria-label="Primary navigation">
              <NavLink to={localizePath('/products')} className="sf-nav-link">
                {t('nav.shopAll')}
              </NavLink>
              {categories.slice(0, 4).map((cat) => (
                <NavLink
                  key={cat.id}
                  to={localizePath(`/categories/${encodeURIComponent(cat.handle)}`)}
                  className="sf-nav-link"
                >
                  {cat.name}
                </NavLink>
              ))}
              <NavLink to={localizePath('/orders/lookup')} className="sf-nav-link">
                {t('nav.trackOrder')}
              </NavLink>
            </nav>
          </div>

          <div className="sf-header-actions">
            {languageSwitcherEnabled && localeOptions.length > 1 ? (
              <div style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                <Globe size={15} color="var(--sf-text-secondary)" aria-hidden="true" />
                <label htmlFor="sf-locale-switcher" className="sf-sr-only">
                  {t('nav.language')}
                </label>
                <select
                  id="sf-locale-switcher"
                  data-testid="language-switcher"
                  aria-label={t('nav.language')}
                  className="sf-select"
                  style={{ width: 'auto', minWidth: 118, padding: '6px 8px', fontSize: 13 }}
                  value={locale}
                  onChange={(e) => setLocale(e.target.value)}
                >
                  {localeOptions.map((opt) => (
                    <option key={opt.code} value={opt.code}>
                      {opt.nativeName}
                    </option>
                  ))}
                </select>
              </div>
            ) : null}

            {displayConversionEnabled && allowedDisplayCurrencies.length > 1 ? (
              <div style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                <label htmlFor="sf-display-currency-switcher" className="sf-sr-only">
                  Display Currency (Indicative Estimate Only)
                </label>
                <select
                  id="sf-display-currency-switcher"
                  data-testid="display-currency-switcher"
                  aria-label="Display Currency (Indicative Estimate Only)"
                  className="sf-select sf-mono"
                  style={{ width: 'auto', minWidth: 92, padding: '6px 8px', fontSize: 13 }}
                  value={displayCurrency}
                  onChange={(e) => setDisplayCurrency(e.target.value)}
                >
                  {allowedDisplayCurrencies.map((code) => (
                    <option key={code} value={code}>
                      {code === baseCurrency ? `${code} (Payable)` : `${code} (Est.)`}
                    </option>
                  ))}
                </select>
              </div>
            ) : null}

            <form
              className="sf-header-search"
              role="search"
              aria-label="Search products"
              onSubmit={handleSearchSubmit}
            >
              <Search size={15} color="var(--sf-text-secondary)" aria-hidden="true" />
              <label htmlFor="sf-header-search-input" className="sf-sr-only">
                {t('nav.searchLabel')}
              </label>
              <input
                id="sf-header-search-input"
                type="search"
                placeholder={t('nav.searchPlaceholder')}
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
              />
            </form>

            <Link
              to={localizePath('/orders/lookup')}
              className="sf-icon-btn"
              aria-label="Guest order lookup"
              title={t('nav.trackOrder')}
            >
              <PackageSearch size={18} aria-hidden="true" />
            </Link>

            <button
              type="button"
              className="sf-icon-btn"
              onClick={openDrawer}
              aria-label={`Open cart, ${itemCount} items`}
              data-testid="header-cart-btn"
            >
              <ShoppingBag size={18} aria-hidden="true" />
              {itemCount > 0 ? (
                <span className="sf-cart-badge sf-tabular" data-testid="cart-badge">
                  {itemCount}
                </span>
              ) : null}
            </button>
          </div>
        </div>

        {mobileMenuOpen ? (
          <nav className="sf-mobile-nav" aria-label="Mobile navigation">
            <form onSubmit={handleSearchSubmit} style={{ display: 'flex', gap: 8 }}>
              <label htmlFor="sf-mobile-search" className="sf-sr-only">
                Search catalog
              </label>
              <input
                id="sf-mobile-search"
                type="search"
                className="sf-input"
                placeholder="Search products or SKU..."
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
              />
              <button type="submit" className="sf-btn sf-btn-primary">
                Search
              </button>
            </form>
            <Link to="/products" className="sf-nav-link" onClick={() => setMobileMenuOpen(false)}>
              Shop All Products
            </Link>
            {categories.map((cat) => (
              <Link
                key={cat.id}
                to={`/categories/${encodeURIComponent(cat.handle)}`}
                className="sf-nav-link"
                onClick={() => setMobileMenuOpen(false)}
              >
                {cat.name}
              </Link>
            ))}
            <Link to="/cart" className="sf-nav-link" onClick={() => setMobileMenuOpen(false)}>
              Shopping Cart ({itemCount})
            </Link>
            <Link to="/orders/lookup" className="sf-nav-link" onClick={() => setMobileMenuOpen(false)}>
              Track Guest Order
            </Link>
          </nav>
        ) : null}
      </header>

      <main id="main-content" className="sf-main">
        <div className="sf-container">
          <Outlet />
        </div>
      </main>

      <footer className="sf-footer">
        <div className="sf-container">
          <div className="sf-footer-grid">
            <div>
              <div className="sf-brand" style={{ marginBottom: 10 }}>
                <span className="sf-brand-mark" aria-hidden="true">
                  {brandInitial}
                </span>
                <span>{theme.brandName}</span>
              </div>
              <p style={{ margin: 0, maxWidth: '42ch' }}>{theme.footer.tagline}</p>
            </div>

            <div>
              <strong style={{ color: 'var(--sf-text-primary)' }}>{t('footer.shop')}</strong>
              <div className="sf-footer-links">
                <Link to={localizePath('/products')}>{t('footer.allProducts')}</Link>
                <Link to={localizePath('/search')}>{t('footer.searchCatalog')}</Link>
                {categories.slice(0, 4).map((cat) => (
                  <Link key={cat.id} to={localizePath(`/categories/${encodeURIComponent(cat.handle)}`)}>
                    {cat.name}
                  </Link>
                ))}
              </div>
            </div>

            <div>
              <strong style={{ color: 'var(--sf-text-primary)' }}>{t('footer.customerCare')}</strong>
              <div className="sf-footer-links">
                <Link to={localizePath('/cart')}>{t('nav.cart')}</Link>
                <Link to={localizePath('/orders/lookup')}>{t('footer.guestLookup')}</Link>
                <Link to={localizePath('/privacy')}>{t('footer.privacy')}</Link>
              </div>
            </div>
          </div>

          <div className="sf-footer-bottom">
            <span>© {new Date().getFullYear()} {theme.footer.copyright}. Powered by FERQORA.</span>
            <span className="sf-mono" style={{ fontSize: 12 }}>
              Theme: {theme.themeId} v{theme.themeVersion}
              {theme.isSystemDefault ? ' (default)' : ` r${theme.revision}`}
            </span>
          </div>
        </div>
      </footer>

      <CartDrawer />
    </div>
  );
}
