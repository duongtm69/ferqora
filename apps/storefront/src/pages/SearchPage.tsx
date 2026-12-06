import React, { useCallback, useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Search, X } from 'lucide-react';
import type { Product, StorefrontProductSort } from '@ferqora/sdk';
import { useStorefront } from '../features/theme/ThemeContext';
import { ProductCard } from '../components/ProductCard';
import { EmptyState, ErrorState, ProductGridSkeleton } from '../components/States';
import { formatStorefrontError } from '../lib/sdk';
import { applySeoMetadata } from '../lib/seo';

export default function SearchPage(): React.JSX.Element {
  const [searchParams, setSearchParams] = useSearchParams();
  const { client, config, configReady, theme } = useStorefront();

  const urlQuery = searchParams.get('q') ?? '';
  const sortParam = (searchParams.get('sort') as StorefrontProductSort | null) ?? 'newest';
  const [inputValue, setInputValue] = useState(urlQuery);
  const [results, setResults] = useState<readonly Product[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [loadingMore, setLoadingMore] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setInputValue(urlQuery);
  }, [urlQuery]);

  // Debounced URL sync for shareable server-side search
  useEffect(() => {
    const trimmed = inputValue.trim();
    if (trimmed === urlQuery.trim()) return;
    const timer = window.setTimeout(() => {
      const next = new URLSearchParams(searchParams);
      if (trimmed) {
        next.set('q', trimmed);
      } else {
        next.delete('q');
      }
      setSearchParams(next, { replace: true });
    }, 260);
    return () => window.clearTimeout(timer);
  }, [inputValue, searchParams, setSearchParams, urlQuery]);

  useEffect(() => {
    applySeoMetadata({
      title: urlQuery ? `Search: ${urlQuery} — ${theme.brandName}` : `Search — ${theme.brandName}`,
      description: `Search published products by title, handle, or SKU on ${theme.brandName}.`,
      canonicalPath: '/search',
    });
  }, [theme.brandName, urlQuery]);

  const runSearch = useCallback(async () => {
    if (!configReady) return;
    setLoading(true);
    setError(null);
    try {
      const page = await client.listProducts({
        q: urlQuery.trim() || undefined,
        sort: sortParam,
        limit: 12,
      });
      setResults(page.items);
      setNextCursor(page.next_cursor);
    } catch (err) {
      setError(formatStorefrontError(err).message);
      setResults([]);
      setNextCursor(null);
    } finally {
      setLoading(false);
    }
  }, [client, configReady, sortParam, urlQuery]);

  useEffect(() => {
    void runSearch();
  }, [runSearch]);

  const handleLoadMore = async () => {
    if (!nextCursor || loadingMore) return;
    setLoadingMore(true);
    try {
      const page = await client.listProducts({
        q: urlQuery.trim() || undefined,
        sort: sortParam,
        limit: 12,
        cursor: nextCursor,
      });
      setResults((prev) => [...prev, ...page.items]);
      setNextCursor(page.next_cursor);
    } catch (err) {
      setError(formatStorefrontError(err).message);
    } finally {
      setLoadingMore(false);
    }
  };

  return (
    <div>
      <nav className="sf-breadcrumbs" aria-label="Breadcrumb">
        <Link to="/">Home</Link>
        <span aria-hidden="true">/</span>
        <span aria-current="page">Search</span>
      </nav>

      <h1 style={{ fontSize: 'clamp(24px, 3vw, 34px)', marginBottom: 16 }}>Search Catalog</h1>

      <form
        className="sf-toolbar"
        role="search"
        onSubmit={(e) => {
          e.preventDefault();
          const next = new URLSearchParams(searchParams);
          if (inputValue.trim()) next.set('q', inputValue.trim());
          else next.delete('q');
          setSearchParams(next, { replace: true });
        }}
      >
        <div style={{ display: 'flex', flex: 1, minWidth: 240, gap: 8, alignItems: 'center' }}>
          <Search size={18} color="var(--sf-text-secondary)" aria-hidden="true" />
          <label htmlFor="sf-search-page-input" className="sf-sr-only">
            Search products by name, handle, or SKU
          </label>
          <input
            id="sf-search-page-input"
            type="search"
            className="sf-input"
            placeholder="Search by product title, handle, or SKU..."
            value={inputValue}
            onChange={(e) => setInputValue(e.target.value)}
            data-testid="search-page-input"
          />
          {inputValue ? (
            <button
              type="button"
              className="sf-icon-btn"
              aria-label="Clear search"
              onClick={() => {
                setInputValue('');
                const next = new URLSearchParams(searchParams);
                next.delete('q');
                setSearchParams(next, { replace: true });
              }}
            >
              <X size={16} />
            </button>
          ) : null}
          <button type="submit" className="sf-btn sf-btn-primary">
            Search
          </button>
        </div>

        <select
          aria-label="Sort search results"
          className="sf-select"
          style={{ width: 'auto', minWidth: 170 }}
          value={sortParam}
          onChange={(e) => {
            const next = new URLSearchParams(searchParams);
            next.set('sort', e.target.value);
            setSearchParams(next, { replace: true });
          }}
        >
          <option value="newest">Newest arrivals</option>
          <option value="price_asc">Price: Low to High</option>
          <option value="price_desc">Price: High to Low</option>
          <option value="title_asc">Name: A to Z</option>
        </select>
      </form>

      {urlQuery.trim() ? (
        <p style={{ margin: '0 0 18px', fontSize: 14, color: 'var(--sf-text-secondary)' }} role="status">
          {loading
            ? `Searching for "${urlQuery.trim()}"...`
            : `Showing ${results.length} result${results.length === 1 ? '' : 's'} for "${urlQuery.trim()}"`}
        </p>
      ) : null}

      {loading ? (
        <ProductGridSkeleton count={4} />
      ) : error ? (
        <ErrorState title="Search unavailable" message={error} onRetry={() => void runSearch()} />
      ) : results.length === 0 ? (
        <EmptyState
          title="No matching products"
          description={
            urlQuery.trim()
              ? `We could not find any published products matching "${urlQuery.trim()}". Try another keyword or SKU.`
              : 'No published products are currently available.'
          }
          action={
            <Link to="/products" className="sf-btn sf-btn-secondary">
              Browse all products
            </Link>
          }
        />
      ) : (
        <>
          <div className="sf-product-grid" data-testid="search-results-grid">
            {results.map((product) => (
              <ProductCard key={product.id} product={product} locale={config.defaultLocale} />
            ))}
          </div>
          {nextCursor ? (
            <div style={{ marginTop: 28, textAlign: 'center' }}>
              <button
                type="button"
                className="sf-btn sf-btn-secondary"
                disabled={loadingMore}
                onClick={() => void handleLoadMore()}
              >
                {loadingMore ? 'Loading...' : 'Load more results'}
              </button>
            </div>
          ) : null}
        </>
      )}
    </div>
  );
}
