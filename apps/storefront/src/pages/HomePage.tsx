import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, CheckCircle2, Lock, ShieldCheck, Truck } from 'lucide-react';
import type { Product } from '@ferqora/sdk';
import { useStorefront } from '../features/theme/ThemeContext';
import { ProductCard } from '../components/ProductCard';
import { EmptyState, ErrorState, ProductGridSkeleton } from '../components/States';
import { formatStorefrontError } from '../lib/sdk';
import { applySeoMetadata, buildWebSiteJsonLd } from '../lib/seo';

export default function HomePage(): React.JSX.Element {
  const { client, config, configReady, theme, categories } = useStorefront();
  const [products, setProducts] = useState<readonly Product[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const origin = typeof window !== 'undefined' ? window.location.origin : '';
    applySeoMetadata({
      title: `${theme.brandName} — Online Storefront`,
      description: theme.hero.subheading,
      canonicalPath: '/',
      ogType: 'website',
      ogImage: theme.hero.imageUrl,
      jsonLd: buildWebSiteJsonLd(theme.brandName, origin, config.defaultLocale),
      locale: config.defaultLocale,
      defaultLocale: config.defaultLocale,
    });
  }, [config.defaultLocale, theme.brandName, theme.hero.imageUrl, theme.hero.subheading]);

  const loadFeatured = useCallback(async () => {
    if (!configReady) return;
    setLoading(true);
    setError(null);
    try {
      const page = await client.listProducts({ limit: 8, sort: 'newest' });
      setProducts(page.items);
    } catch (err) {
      setError(formatStorefrontError(err).message);
    } finally {
      setLoading(false);
    }
  }, [client, configReady]);

  useEffect(() => {
    void loadFeatured();
  }, [loadFeatured]);

  return (
    <div>
      <section className="sf-hero" aria-label="Featured storefront banner" data-testid="storefront-hero">
        <div>
          <span className="sf-eyebrow">{theme.hero.eyebrow}</span>
          <h1>{theme.hero.heading}</h1>
          <p>{theme.hero.subheading}</p>
          <div className="sf-hero-actions">
            <Link to={theme.hero.ctaHref} className="sf-btn sf-btn-primary">
              {theme.hero.ctaLabel}
              <ArrowRight size={16} aria-hidden="true" />
            </Link>
            <Link to={theme.hero.secondaryCtaHref} className="sf-btn sf-btn-secondary">
              {theme.hero.secondaryCtaLabel}
            </Link>
          </div>
        </div>

        <div className="sf-hero-visual">
          {theme.hero.imageUrl ? (
            <img
              src={theme.hero.imageUrl}
              alt={theme.hero.heading}
              style={{ borderRadius: 10, width: '100%', maxHeight: 260, objectFit: 'cover' }}
            />
          ) : (
            <>
              <div className="sf-trust-item">
                <span className="sf-trust-icon" aria-hidden="true">
                  <ShieldCheck size={18} />
                </span>
                <div>
                  <strong>Authoritative Server Pricing</strong>
                  <div style={{ color: 'var(--sf-text-secondary)', fontSize: 13 }}>
                    Exact minor-unit quotes verified at checkout with zero hidden markups.
                  </div>
                </div>
              </div>
              <div className="sf-trust-item">
                <span className="sf-trust-icon" aria-hidden="true">
                  <Truck size={18} />
                </span>
                <div>
                  <strong>Physical & Instant Digital Goods</strong>
                  <div style={{ color: 'var(--sf-text-secondary)', fontSize: 13 }}>
                    Live regional shipping rates for parcels; instant fulfillment for digital editions.
                  </div>
                </div>
              </div>
              <div className="sf-trust-item">
                <span className="sf-trust-icon" aria-hidden="true">
                  <Lock size={18} />
                </span>
                <div>
                  <strong>Privacy-First Guest Checkout</strong>
                  <div style={{ color: 'var(--sf-text-secondary)', fontSize: 13 }}>
                    No account required — track orders anytime with a single-order cryptographic token.
                  </div>
                </div>
              </div>
            </>
          )}
        </div>
      </section>

      {categories.length > 0 ? (
        <section className="sf-section" aria-labelledby="home-categories-heading">
          <div className="sf-section-header">
            <h2 id="home-categories-heading">Browse Categories</h2>
            <Link to="/products" className="sf-link-accent">
              View all products
              <ArrowRight size={15} aria-hidden="true" />
            </Link>
          </div>
          <div className="sf-category-strip">
            {categories.map((cat) => (
              <Link
                key={cat.id}
                to={`/categories/${encodeURIComponent(cat.handle)}`}
                className="sf-category-card"
                data-testid={`category-card-${cat.handle}`}
              >
                <strong>{cat.name}</strong>
                <span>{cat.description || 'Explore curated items'}</span>
              </Link>
            ))}
          </div>
        </section>
      ) : null}

      <section className="sf-section" aria-labelledby="home-featured-heading">
        <div className="sf-section-header">
          <h2 id="home-featured-heading">Featured Products</h2>
          <Link to="/products" className="sf-link-accent">
            Shop full catalog
            <ArrowRight size={15} aria-hidden="true" />
          </Link>
        </div>

        {loading ? (
          <ProductGridSkeleton count={4} />
        ) : error ? (
          <ErrorState title="Could not load products" message={error} onRetry={() => void loadFeatured()} />
        ) : products.length === 0 ? (
          <EmptyState
            title="No published products yet"
            description="Once the store publishes active products, they will appear here automatically."
            action={
              <Link to="/orders/lookup" className="sf-btn sf-btn-secondary">
                <CheckCircle2 size={16} aria-hidden="true" />
                Track an existing order
              </Link>
            }
          />
        ) : (
          <div className="sf-product-grid" data-testid="featured-product-grid">
            {products.map((product) => (
              <ProductCard key={product.id} product={product} locale={config.defaultLocale} />
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
