import React from 'react';
import { Link } from 'react-router-dom';
import { Download, Package } from 'lucide-react';
import type { Product } from '@ferqora/sdk';
import { PriceDisplay } from './PriceDisplay';
import { safeImageUrl } from '../lib/safeText';

export function ProductCard({
  product,
  locale = 'en-US',
}: {
  readonly product: Product;
  readonly locale?: string;
}): React.JSX.Element {
  const primaryVariant = product.variants[0];
  const primaryMedia = product.media?.[0];
  const imageUrl = safeImageUrl(primaryMedia?.url);
  const allDigital = product.variants.length > 0 && product.variants.every((v) => !v.requires_shipping);
  const anySellable = product.variants.some((v) => v.available_for_sale);

  return (
    <article className="sf-product-card" data-testid={`product-card-${product.handle}`}>
      <Link
        to={`/products/${encodeURIComponent(product.handle)}`}
        className="sf-product-media"
        aria-label={`View ${product.title}`}
      >
        {imageUrl ? (
          <img
            src={imageUrl}
            alt={primaryMedia?.alt_text || product.title}
            loading="lazy"
            width={primaryMedia?.width_px ?? undefined}
            height={primaryMedia?.height_px ?? undefined}
          />
        ) : (
          <div className="sf-product-placeholder">
            {allDigital ? (
              <Download size={32} strokeWidth={1.5} aria-hidden="true" />
            ) : (
              <Package size={32} strokeWidth={1.5} aria-hidden="true" />
            )}
            <span style={{ fontSize: 12, fontWeight: 600 }}>
              {allDigital ? 'Digital Edition' : product.variants[0]?.sku ?? product.handle}
            </span>
          </div>
        )}
      </Link>

      <div className="sf-product-body">
        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
          {allDigital ? (
            <span className="sf-badge sf-badge-brand">Instant Digital</span>
          ) : anySellable ? (
            <span className="sf-badge sf-badge-success">In stock</span>
          ) : (
            <span className="sf-badge sf-badge-danger">Out of stock</span>
          )}
          {product.variants.length > 1 ? (
            <span className="sf-badge sf-badge-neutral">{product.variants.length} options</span>
          ) : null}
        </div>

        <h3 className="sf-product-title">
          <Link to={`/products/${encodeURIComponent(product.handle)}`}>{product.title}</Link>
        </h3>

        {product.subtitle ? <p className="sf-product-meta" style={{ margin: 0 }}>{product.subtitle}</p> : null}

        <div style={{ marginTop: 'auto', paddingTop: 6 }}>
          {primaryVariant ? (
            <PriceDisplay
              price={primaryVariant.price}
              compareAt={primaryVariant.compare_at_price}
              locale={locale}
            />
          ) : (
            <span className="sf-product-meta">Unavailable</span>
          )}
        </div>
      </div>
    </article>
  );
}
