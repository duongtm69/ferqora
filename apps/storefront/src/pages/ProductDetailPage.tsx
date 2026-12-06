import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { Check, Download, Package, ShoppingBag, Truck } from 'lucide-react';
import type { Product, ProductVariant } from '@ferqora/sdk';
import { useStorefront } from '../features/theme/ThemeContext';
import { useI18n } from '../features/i18n/I18nContext';
import { useCart } from '../features/cart/CartContext';
import { PriceDisplay } from '../components/PriceDisplay';
import { QuantitySelector } from '../components/QuantitySelector';
import { EmptyState, ErrorState } from '../components/States';
import { formatStorefrontError } from '../lib/sdk';
import { formatMoney } from '../lib/money';
import { htmlToPlainParagraphs, safeImageUrl } from '../lib/safeText';
import {
  applySeoMetadata,
  buildBreadcrumbJsonLd,
  buildJsonLdGraph,
  buildProductJsonLd,
} from '../lib/seo';

export default function ProductDetailPage(): React.JSX.Element {
  const { handle } = useParams<{ handle: string }>();
  const { client, configReady, theme } = useStorefront();
  const { locale, defaultLocale, enabledLocales, t, localizePath } = useI18n();
  const { addItem, mutating } = useCart();

  const [product, setProduct] = useState<Product | null>(null);
  const [selectedVariantId, setSelectedVariantId] = useState<string>('');
  const [selectedImageIdx, setSelectedImageIdx] = useState<number>(0);
  const [quantity, setQuantity] = useState<number>(1);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [notFound, setNotFound] = useState<boolean>(false);
  const [justAdded, setJustAdded] = useState<boolean>(false);

  const loadProduct = useCallback(async () => {
    if (!configReady || !handle) return;
    setLoading(true);
    setError(null);
    setNotFound(false);
    try {
      const data = await client.getProductByHandle(handle, { locale });
      setProduct(data);
      const firstSellable = data.variants.find((v) => v.available_for_sale) ?? data.variants[0];
      setSelectedVariantId(firstSellable?.id ?? '');
      setSelectedImageIdx(0);
      setQuantity(1);
    } catch (err) {
      const formatted = formatStorefrontError(err);
      if (formatted.status === 404 || formatted.code === 'PRODUCT_NOT_FOUND') {
        setNotFound(true);
      } else {
        setError(formatted.message);
      }
      setProduct(null);
    } finally {
      setLoading(false);
    }
  }, [client, configReady, handle, locale]);

  useEffect(() => {
    void loadProduct();
  }, [loadProduct]);

  const selectedVariant: ProductVariant | null = useMemo(() => {
    if (!product) return null;
    return product.variants.find((v) => v.id === selectedVariantId) ?? product.variants[0] ?? null;
  }, [product, selectedVariantId]);

  const safeGallery = useMemo(() => {
    if (!product?.media) return [];
    return product.media
      .map((m) => ({ ...m, safeUrl: safeImageUrl(m.url) }))
      .filter((m): m is typeof m & { safeUrl: string } => m.safeUrl !== null);
  }, [product]);

  useEffect(() => {
    if (!product) return;
    const origin = typeof window !== 'undefined' ? window.location.origin : '';
    const canonicalPath = `/products/${encodeURIComponent(product.handle)}`;
    applySeoMetadata({
      title: `${product.seo_title || product.title} — ${theme.brandName}`,
      description:
        product.seo_description ||
        product.subtitle ||
        htmlToPlainParagraphs(product.description_html)[0] ||
        product.title,
      canonicalPath,
      ogType: 'product',
      ogImage: safeGallery[0]?.safeUrl ?? null,
      jsonLd: buildJsonLdGraph([
        buildProductJsonLd(product, theme.brandName, origin, locale),
        buildBreadcrumbJsonLd(
          [
            { name: t('nav.home'), path: '/' },
            { name: t('nav.products'), path: '/products' },
            { name: product.title, path: canonicalPath },
          ],
          origin
        ),
      ]),
      locale,
      defaultLocale,
      enabledLocales,
    });
  }, [defaultLocale, enabledLocales, locale, product, safeGallery, t, theme.brandName]);

  if (loading) {
    return (
      <div className="sf-pdp-layout" aria-busy="true" aria-label="Loading product details">
        <div className="sf-skeleton" style={{ aspectRatio: '4 / 3' }} />
        <div className="sf-pdp-panel">
          <div className="sf-skeleton" style={{ height: 32, width: '70%' }} />
          <div className="sf-skeleton" style={{ height: 24, width: '35%' }} />
          <div className="sf-skeleton" style={{ height: 80, width: '100%' }} />
        </div>
      </div>
    );
  }

  if (notFound) {
    return (
      <EmptyState
        title="Product not found"
        description="This product may have been archived or is no longer available."
        action={
          <Link to="/products" className="sf-btn sf-btn-primary">
            Back to catalog
          </Link>
        }
      />
    );
  }

  if (error || !product) {
    return (
      <ErrorState
        title="Unable to load product"
        message={error ?? 'Product data could not be retrieved.'}
        onRetry={() => void loadProduct()}
      />
    );
  }

  const descriptionParagraphs = htmlToPlainParagraphs(product.description_html);
  const activeImage = safeGallery[selectedImageIdx] ?? safeGallery[0] ?? null;

  const isDigitalUntracked =
    selectedVariant !== null &&
    selectedVariant.requires_shipping === false &&
    selectedVariant.track_inventory === false;

  const maxOrderableQty =
    selectedVariant &&
    selectedVariant.track_inventory !== false &&
    !selectedVariant.allow_backorder &&
    typeof selectedVariant.available_quantity === 'number' &&
    selectedVariant.available_quantity > 0
      ? Math.min(99, selectedVariant.available_quantity)
      : 99;

  const handleAddToCart = async () => {
    if (!selectedVariant || !selectedVariant.available_for_sale) return;
    const ok = await addItem(selectedVariant.id, quantity, true);
    if (ok) {
      setJustAdded(true);
      window.setTimeout(() => setJustAdded(false), 2200);
    }
  };

  return (
    <div>
      <nav className="sf-breadcrumbs" aria-label="Breadcrumb">
        <Link to={localizePath('/')}>{t('nav.home')}</Link>
        <span aria-hidden="true">/</span>
        <Link to={localizePath('/products')}>{t('nav.products')}</Link>
        {product.categories && product.categories[0] ? (
          <>
            <span aria-hidden="true">/</span>
            <Link to={localizePath(`/categories/${encodeURIComponent(product.categories[0].handle)}`)}>
              {product.categories[0].name}
            </Link>
          </>
        ) : null}
        <span aria-hidden="true">/</span>
        <span aria-current="page">{product.title}</span>
      </nav>

      <div className="sf-pdp-layout">
        <div>
          <div className="sf-gallery-main">
            {activeImage ? (
              <img
                src={activeImage.safeUrl}
                alt={activeImage.alt_text || product.title}
                style={{ width: '100%', height: '100%', objectFit: 'cover' }}
              />
            ) : (
              <div className="sf-product-placeholder" style={{ padding: 48 }}>
                {isDigitalUntracked ? (
                  <Download size={54} strokeWidth={1.4} aria-hidden="true" />
                ) : (
                  <Package size={54} strokeWidth={1.4} aria-hidden="true" />
                )}
                <strong>{product.title}</strong>
                {selectedVariant ? (
                  <span className="sf-mono" style={{ fontSize: 13 }}>
                    {selectedVariant.sku}
                  </span>
                ) : null}
              </div>
            )}
          </div>

          {safeGallery.length > 1 ? (
            <div className="sf-gallery-thumbs" role="group" aria-label="Product gallery thumbnails">
              {safeGallery.map((img, idx) => (
                <button
                  key={img.id}
                  type="button"
                  className="sf-gallery-thumb"
                  aria-pressed={idx === selectedImageIdx}
                  aria-label={`Show image ${idx + 1} of ${safeGallery.length}`}
                  onClick={() => setSelectedImageIdx(idx)}
                >
                  <img
                    src={img.safeUrl}
                    alt={img.alt_text || `${product.title} view ${idx + 1}`}
                    style={{ width: '100%', height: '100%', objectFit: 'cover' }}
                  />
                </button>
              ))}
            </div>
          ) : null}
        </div>

        <div className="sf-pdp-panel" data-testid="pdp-details">
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              {isDigitalUntracked ? (
                <span className="sf-badge sf-badge-brand">Instant Digital Delivery</span>
              ) : selectedVariant?.available_for_sale ? (
                <span className="sf-badge sf-badge-success" data-testid="pdp-stock-badge">
                  {selectedVariant.track_inventory === false
                    ? 'Available'
                    : selectedVariant.allow_backorder && (selectedVariant.available_quantity ?? 0) <= 0
                      ? 'Available on backorder'
                      : `In stock (${selectedVariant.available_quantity ?? 0} available)`}
                </span>
              ) : (
                <span className="sf-badge sf-badge-danger" data-testid="pdp-stock-badge">
                  Out of stock
                </span>
              )}
              {selectedVariant ? (
                <span className="sf-badge sf-badge-neutral sf-mono" data-testid="pdp-sku">
                  SKU: {selectedVariant.sku}
                </span>
              ) : null}
            </div>

            <h1 style={{ fontSize: 'clamp(24px, 3vw, 32px)' }}>{product.title}</h1>
            {product.subtitle ? (
              <p style={{ margin: 0, color: 'var(--sf-text-secondary)' }}>{product.subtitle}</p>
            ) : null}
          </div>

          {selectedVariant ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
              <PriceDisplay
                price={selectedVariant.price}
                compareAt={selectedVariant.compare_at_price}
                locale={locale}
                size="lg"
              />
              <span
                style={{ fontSize: 12, color: 'var(--sf-text-secondary)' }}
                data-testid="pdp-currency-lock-note"
              >
                {t('pdp.currencyLocked', { currency: selectedVariant.price.currency })}
              </span>
            </div>
          ) : null}

          {product.variants.length > 1 ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <span style={{ fontSize: 13, fontWeight: 700 }}>Choose variant</span>
              <div className="sf-variant-grid" role="group" aria-label="Product variants">
                {product.variants.map((variant) => {
                  const selected = variant.id === selectedVariant?.id;
                  return (
                    <button
                      key={variant.id}
                      type="button"
                      className="sf-variant-btn"
                      aria-pressed={selected}
                      data-testid={`variant-option-${variant.sku}`}
                      onClick={() => {
                        setSelectedVariantId(variant.id);
                        setQuantity(1);
                        const linkedIdx = safeGallery.findIndex((m) => m.variant_id === variant.id);
                        if (linkedIdx >= 0) setSelectedImageIdx(linkedIdx);
                      }}
                    >
                      <strong style={{ fontSize: 14 }}>{variant.title}</strong>
                      <span style={{ fontSize: 12, color: 'var(--sf-text-secondary)' }}>
                        {formatMoney(variant.price, locale)} ·{' '}
                        {variant.available_for_sale
                          ? variant.requires_shipping
                            ? 'In stock'
                            : 'Digital'
                          : 'Out of stock'}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          ) : null}

          <div style={{ display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
            <QuantitySelector
              value={quantity}
              min={1}
              max={maxOrderableQty}
              disabled={!selectedVariant?.available_for_sale || mutating}
              onChange={setQuantity}
            />
            <button
              type="button"
              className="sf-btn sf-btn-primary"
              style={{ flex: 1, minWidth: 190 }}
              disabled={!selectedVariant?.available_for_sale || mutating}
              onClick={() => void handleAddToCart()}
              data-testid="add-to-cart-btn"
            >
              {justAdded ? (
                <>
                  <Check size={17} aria-hidden="true" />
                  {t('pdp.addedToCart')}
                </>
              ) : (
                <>
                  <ShoppingBag size={17} aria-hidden="true" />
                  {selectedVariant?.available_for_sale ? t('pdp.addToCart') : t('pdp.outOfStock')}
                </>
              )}
            </button>
          </div>

          <div
            className="sf-alert sf-alert-info"
            style={{ fontSize: 13 }}
          >
            {selectedVariant?.requires_shipping === false ? (
              <>
                <Download size={16} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
                <span>Digital item — no physical shipping address or shipping fee required at checkout.</span>
              </>
            ) : (
              <>
                <Truck size={16} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
                <span>Live regional shipping options and authoritative taxes are calculated at checkout.</span>
              </>
            )}
          </div>

          {descriptionParagraphs.length > 0 ? (
            <div style={{ borderTop: '1px solid var(--sf-border-subtle)', paddingTop: 16 }}>
              <h2 style={{ fontSize: 16, marginBottom: 8 }}>Description</h2>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10, color: 'var(--sf-text-secondary)', fontSize: 14 }}>
                {descriptionParagraphs.map((para, idx) => (
                  <p key={idx} style={{ margin: 0 }}>
                    {para}
                  </p>
                ))}
              </div>
            </div>
          ) : null}

          {product.attributes && product.attributes.length > 0 ? (
            <div style={{ borderTop: '1px solid var(--sf-border-subtle)', paddingTop: 16 }}>
              <h2 style={{ fontSize: 16, marginBottom: 10 }}>Specifications</h2>
              <dl style={{ margin: 0, display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '8px 16px', fontSize: 14 }}>
                {product.attributes.map((attr) => (
                  <React.Fragment key={attr.code}>
                    <dt style={{ color: 'var(--sf-text-secondary)' }}>{attr.name}</dt>
                    <dd style={{ margin: 0, fontWeight: 600 }}>{attr.value}</dd>
                  </React.Fragment>
                ))}
              </dl>
            </div>
          ) : null}
        </div>
      </div>
    </div>
  );
}
