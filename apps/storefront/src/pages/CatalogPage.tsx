import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import type { Product, StorefrontProductSort } from '@ferqora/sdk';
import { useStorefront } from '../features/theme/ThemeContext';
import { useI18n } from '../features/i18n/I18nContext';
import { ProductCard } from '../components/ProductCard';
import { EmptyState, ErrorState, ProductGridSkeleton } from '../components/States';
import { formatStorefrontError } from '../lib/sdk';
import {
  applySeoMetadata,
  buildBreadcrumbJsonLd,
  buildCollectionPageJsonLd,
  buildJsonLdGraph,
} from '../lib/seo';

const PAGE_SIZE = 12;

const SORT_OPTIONS: readonly { value: StorefrontProductSort; label: string }[] = [
  { value: 'newest', label: 'Newest arrivals' },
  { value: 'price_asc', label: 'Price: Low to High' },
  { value: 'price_desc', label: 'Price: High to Low' },
  { value: 'title_asc', label: 'Name: A to Z' },
];

function parseSort(raw: string | null): StorefrontProductSort {
  if (raw === 'price_asc' || raw === 'price_desc' || raw === 'title_asc' || raw === 'newest') {
    return raw;
  }
  return 'newest';
}

export default function CatalogPage(): React.JSX.Element {
  const { handle: categoryHandle } = useParams<{ handle?: string }>();
  const [searchParams, setSearchParams] = useSearchParams();
  const navigate = useNavigate();
  const { client, configReady, theme, categories } = useStorefront();
  const { locale, defaultLocale, enabledLocales, t, localizePath } = useI18n();

  const sort = parseSort(searchParams.get('sort'));
  const activeCategory = useMemo(
    () => (categoryHandle ? categories.find((c) => c.handle === categoryHandle) ?? null : null),
    [categories, categoryHandle]
  );

  const [products, setProducts] = useState<readonly Product[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [loadingMore, setLoadingMore] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const origin = typeof window !== 'undefined' ? window.location.origin : '';
    const title = activeCategory
      ? `${activeCategory.name} — ${theme.brandName}`
      : categoryHandle
        ? `${categoryHandle} — ${theme.brandName}`
        : `${t('catalog.allProducts')} — ${theme.brandName}`;
    const description =
      activeCategory?.description ||
      `Browse published products in ${theme.brandName} with authoritative live pricing.`;
    const canonicalPath = categoryHandle
      ? `/categories/${encodeURIComponent(categoryHandle)}`
      : '/products';
    const crumbs = [
      { name: t('nav.home'), path: '/' },
      ...(categoryHandle
        ? [
            { name: t('nav.products'), path: '/products' },
            { name: activeCategory?.name ?? categoryHandle, path: canonicalPath },
          ]
        : [{ name: t('nav.products'), path: '/products' }]),
    ];

    applySeoMetadata({
      title,
      description,
      canonicalPath,
      locale,
      defaultLocale,
      enabledLocales,
      jsonLd: buildJsonLdGraph([
        buildCollectionPageJsonLd(title, description, products, origin, locale),
        buildBreadcrumbJsonLd(crumbs, origin),
      ]),
    });
  }, [activeCategory, categoryHandle, defaultLocale, enabledLocales, locale, products, t, theme.brandName]);

  const loadFirstPage = useCallback(async () => {
    if (!configReady) return;
    setLoading(true);
    setError(null);
    try {
      const page = await client.listProducts({
        category: categoryHandle,
        sort,
        limit: PAGE_SIZE,
        locale,
      });
      setProducts(page.items);
      setNextCursor(page.next_cursor);
    } catch (err) {
      setError(formatStorefrontError(err).message);
      setProducts([]);
      setNextCursor(null);
    } finally {
      setLoading(false);
    }
  }, [categoryHandle, client, configReady, locale, sort]);

  useEffect(() => {
    void loadFirstPage();
  }, [loadFirstPage]);

  const handleLoadMore = async () => {
    if (!nextCursor || loadingMore) return;
    setLoadingMore(true);
    try {
      const page = await client.listProducts({
        category: categoryHandle,
        sort,
        limit: PAGE_SIZE,
        cursor: nextCursor,
        locale,
      });
      setProducts((prev) => [...prev, ...page.items]);
      setNextCursor(page.next_cursor);
    } catch (err) {
      setError(formatStorefrontError(err).message);
    } finally {
      setLoadingMore(false);
    }
  };

  const handleSortChange = (nextSort: StorefrontProductSort) => {
    const next = new URLSearchParams(searchParams);
    if (nextSort === 'newest') {
      next.delete('sort');
    } else {
      next.set('sort', nextSort);
    }
    setSearchParams(next, { replace: true });
  };

  return (
    <div>
      <nav className="sf-breadcrumbs" aria-label="Breadcrumb">
        <Link to={localizePath('/')}>{t('nav.home')}</Link>
        <span aria-hidden="true">/</span>
        {categoryHandle ? (
          <>
            <Link to={localizePath('/products')}>{t('nav.products')}</Link>
            <span aria-hidden="true">/</span>
            <span aria-current="page">{activeCategory?.name ?? categoryHandle}</span>
          </>
        ) : (
          <span aria-current="page">{t('nav.products')}</span>
        )}
      </nav>

      <div style={{ marginBottom: 20 }}>
        <h1 style={{ fontSize: 'clamp(24px, 3vw, 34px)' }}>
          {activeCategory?.name ?? (categoryHandle ? categoryHandle : t('catalog.allProducts'))}
        </h1>
        {activeCategory?.description ? (
          <p style={{ margin: '8px 0 0', color: 'var(--sf-text-secondary)' }}>
            {activeCategory.description}
          </p>
        ) : null}
      </div>

      <div className="sf-toolbar">
        <div className="sf-pill-group" role="group" aria-label="Filter by category">
          <button
            type="button"
            className={`sf-pill ${!categoryHandle ? 'sf-pill-active' : ''}`}
            aria-pressed={!categoryHandle}
            onClick={() => navigate(sort === 'newest' ? '/products' : `/products?sort=${sort}`)}
          >
            All
          </button>
          {categories.map((cat) => {
            const active = categoryHandle === cat.handle;
            return (
              <button
                key={cat.id}
                type="button"
                className={`sf-pill ${active ? 'sf-pill-active' : ''}`}
                aria-pressed={active}
                onClick={() =>
                  navigate(
                    sort === 'newest'
                      ? `/categories/${encodeURIComponent(cat.handle)}`
                      : `/categories/${encodeURIComponent(cat.handle)}?sort=${sort}`
                  )
                }
              >
                {cat.name}
              </button>
            );
          })}
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <label htmlFor="sf-catalog-sort" style={{ fontSize: 13, fontWeight: 600, whiteSpace: 'nowrap' }}>
            Sort by
          </label>
          <select
            id="sf-catalog-sort"
            className="sf-select"
            style={{ width: 'auto', minWidth: 180 }}
            value={sort}
            onChange={(e) => handleSortChange(parseSort(e.target.value))}
            data-testid="catalog-sort-select"
          >
            {SORT_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>
      </div>

      {loading ? (
        <ProductGridSkeleton count={8} />
      ) : error ? (
        <ErrorState title="Could not load catalog" message={error} onRetry={() => void loadFirstPage()} />
      ) : products.length === 0 ? (
        <EmptyState
          title="No products found"
          description={
            categoryHandle
              ? 'There are currently no published products in this category.'
              : 'There are currently no published products available.'
          }
          action={
            categoryHandle ? (
              <Link to="/products" className="sf-btn sf-btn-primary">
                View all products
              </Link>
            ) : undefined
          }
        />
      ) : (
        <>
          <div className="sf-product-grid" data-testid="catalog-product-grid">
            {products.map((product) => (
              <ProductCard key={product.id} product={product} locale={locale} />
            ))}
          </div>

          {nextCursor ? (
            <div style={{ marginTop: 28, textAlign: 'center' }}>
              <button
                type="button"
                className="sf-btn sf-btn-secondary"
                disabled={loadingMore}
                onClick={() => void handleLoadMore()}
                data-testid="catalog-load-more"
              >
                {loadingMore ? 'Loading more...' : 'Load more products'}
              </button>
            </div>
          ) : null}
        </>
      )}
    </div>
  );
}
