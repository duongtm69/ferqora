import type { Product } from '@ferqora/sdk';
import { currencyMinorDigits } from './money';

export interface SeoMetadata {
  readonly title: string;
  readonly description: string;
  readonly canonicalPath?: string;
  readonly ogType?: 'website' | 'product';
  readonly ogImage?: string | null;
  readonly jsonLd?: Record<string, unknown> | null;
  readonly locale?: string;
  readonly defaultLocale?: string;
  readonly enabledLocales?: readonly string[];
  readonly robots?: string;
}

function upsertMeta(selector: string, attrName: 'name' | 'property', attrValue: string, content: string): void {
  if (typeof document === 'undefined') return;
  let el = document.head.querySelector<HTMLMetaElement>(selector);
  if (!el) {
    el = document.createElement('meta');
    el.setAttribute(attrName, attrValue);
    document.head.appendChild(el);
  }
  el.setAttribute('content', content);
}

function upsertCanonical(href: string): void {
  if (typeof document === 'undefined') return;
  let link = document.head.querySelector<HTMLLinkElement>('link[rel="canonical"]');
  if (!link) {
    link = document.createElement('link');
    link.setAttribute('rel', 'canonical');
    document.head.appendChild(link);
  }
  link.setAttribute('href', href);
}

function upsertHreflangAlternates(
  origin: string,
  cleanPath: string,
  enabledLocales?: readonly string[],
  defaultLocale?: string
): void {
  if (typeof document === 'undefined') return;
  document.head
    .querySelectorAll('link[rel="alternate"][data-ferqora-hreflang="true"]')
    .forEach((el) => el.remove());

  if (!enabledLocales || enabledLocales.length === 0) return;

  const defLocale = defaultLocale ?? enabledLocales[0] ?? 'en-US';
  const suffix = cleanPath === '/' ? '' : cleanPath;

  for (const loc of enabledLocales) {
    const link = document.createElement('link');
    link.setAttribute('rel', 'alternate');
    link.setAttribute('hreflang', loc);
    const href = loc.toLowerCase() === defLocale.toLowerCase()
      ? `${origin}${cleanPath}`
      : `${origin}/${encodeURIComponent(loc)}${suffix}`;
    link.setAttribute('href', href);
    link.dataset.ferqoraHreflang = 'true';
    document.head.appendChild(link);
  }

  const xDefault = document.createElement('link');
  xDefault.setAttribute('rel', 'alternate');
  xDefault.setAttribute('hreflang', 'x-default');
  xDefault.setAttribute('href', `${origin}${cleanPath}`);
  xDefault.dataset.ferqoraHreflang = 'true';
  document.head.appendChild(xDefault);
}

function upsertJsonLd(data: Record<string, unknown> | null | undefined): void {
  if (typeof document === 'undefined') return;
  const existing = document.head.querySelector<HTMLScriptElement>('script[data-ferqora-jsonld="true"]');
  if (!data) {
    existing?.remove();
    return;
  }
  const script = existing ?? document.createElement('script');
  script.type = 'application/ld+json';
  script.dataset.ferqoraJsonld = 'true';
  // Escape closing script sequence for defense-in-depth
  script.textContent = JSON.stringify(data).replace(/</g, '\\u003c');
  if (!existing) {
    document.head.appendChild(script);
  }
}

export function applySeoMetadata(meta: SeoMetadata): void {
  if (typeof document === 'undefined') return;
  document.title = meta.title;
  upsertMeta('meta[name="description"]', 'name', 'description', meta.description);
  upsertMeta('meta[property="og:title"]', 'property', 'og:title', meta.title);
  upsertMeta('meta[property="og:description"]', 'property', 'og:description', meta.description);
  upsertMeta('meta[property="og:type"]', 'property', 'og:type', meta.ogType ?? 'website');
  upsertMeta(
    'meta[name="twitter:card"]',
    'name',
    'twitter:card',
    meta.ogImage ? 'summary_large_image' : 'summary'
  );
  upsertMeta('meta[name="twitter:title"]', 'name', 'twitter:title', meta.title);
  upsertMeta('meta[name="twitter:description"]', 'name', 'twitter:description', meta.description);

  if (meta.locale) {
    upsertMeta('meta[property="og:locale"]', 'property', 'og:locale', meta.locale.replace('-', '_'));
  }
  if (meta.robots) {
    upsertMeta('meta[name="robots"]', 'name', 'robots', meta.robots);
  }
  if (meta.ogImage) {
    upsertMeta('meta[property="og:image"]', 'property', 'og:image', meta.ogImage);
    upsertMeta('meta[name="twitter:image"]', 'name', 'twitter:image', meta.ogImage);
  }
  if (meta.canonicalPath && typeof window !== 'undefined') {
    const cleanPath = meta.canonicalPath.startsWith('/') ? meta.canonicalPath : `/${meta.canonicalPath}`;
    const defLocale = meta.defaultLocale ?? 'en-US';
    const isNonDefaultLocale =
      Boolean(meta.locale) && meta.locale!.toLowerCase() !== defLocale.toLowerCase();
    const canonicalHref = isNonDefaultLocale
      ? `${window.location.origin}/${encodeURIComponent(meta.locale!)}${cleanPath === '/' ? '' : cleanPath}`
      : `${window.location.origin}${cleanPath}`;
    upsertCanonical(canonicalHref);
    upsertHreflangAlternates(window.location.origin, cleanPath, meta.enabledLocales, defLocale);
  }
  upsertJsonLd(meta.jsonLd);
}

function formatSchemaDecimal(amountMinor: number, currency: string): string {
  const digits = currencyMinorDigits(currency);
  const abs = BigInt(Math.abs(Math.trunc(amountMinor)));
  const factor = 10n ** BigInt(digits);
  const major = abs / factor;
  const minor = abs % factor;
  return digits > 0 ? `${major.toString()}.${minor.toString().padStart(digits, '0')}` : major.toString();
}

export function buildProductJsonLd(
  product: Product,
  storeName: string,
  origin: string,
  locale?: string
): Record<string, unknown> {
  const offers = product.variants.map((v) => ({
    '@type': 'Offer',
    sku: v.sku,
    priceCurrency: v.price.currency,
    price: formatSchemaDecimal(v.price.amount_minor, v.price.currency),
    availability: v.available_for_sale ? 'https://schema.org/InStock' : 'https://schema.org/OutOfStock',
    url: `${origin}/products/${encodeURIComponent(product.handle)}`,
  }));

  const images = (product.media ?? []).map((m) => m.url).filter((u) => u.startsWith('https://'));

  return {
    '@context': 'https://schema.org',
    '@type': 'Product',
    ...(locale ? { inLanguage: locale } : {}),
    name: product.title,
    description: product.seo_description ?? product.subtitle ?? product.title,
    brand: { '@type': 'Brand', name: storeName },
    ...(images.length > 0 ? { image: images } : {}),
    offers: offers.length === 1 ? offers[0] : offers,
  };
}

export function buildWebSiteJsonLd(
  storeName: string,
  origin: string,
  locale?: string
): Record<string, unknown> {
  const cleanOrigin = origin || 'https://example.invalid';
  return {
    '@context': 'https://schema.org',
    '@type': 'WebSite',
    ...(locale ? { inLanguage: locale } : {}),
    name: storeName,
    url: cleanOrigin,
    potentialAction: {
      '@type': 'SearchAction',
      target: `${cleanOrigin}/search?q={search_term_string}`,
      'query-input': 'required name=search_term_string',
    },
  };
}

export function buildBreadcrumbJsonLd(
  items: readonly { readonly name: string; readonly path: string }[],
  origin: string
): Record<string, unknown> {
  const cleanOrigin = origin || 'https://example.invalid';
  return {
    '@context': 'https://schema.org',
    '@type': 'BreadcrumbList',
    itemListElement: items.map((item, idx) => ({
      '@type': 'ListItem',
      position: idx + 1,
      name: item.name,
      item: `${cleanOrigin}${item.path.startsWith('/') ? item.path : `/${item.path}`}`,
    })),
  };
}

export function buildCollectionPageJsonLd(
  title: string,
  description: string,
  products: readonly Product[],
  origin: string,
  locale?: string
): Record<string, unknown> {
  const cleanOrigin = origin || 'https://example.invalid';
  return {
    '@context': 'https://schema.org',
    '@type': 'CollectionPage',
    ...(locale ? { inLanguage: locale } : {}),
    name: title,
    description,
    mainEntity: {
      '@type': 'ItemList',
      numberOfItems: products.length,
      itemListElement: products.slice(0, 24).map((p, idx) => ({
        '@type': 'ListItem',
        position: idx + 1,
        url: `${cleanOrigin}/products/${encodeURIComponent(p.handle)}`,
        name: p.title,
      })),
    },
  };
}

export function buildJsonLdGraph(
  nodes: readonly Record<string, unknown>[]
): Record<string, unknown> {
  return {
    '@context': 'https://schema.org',
    '@graph': nodes.map((node) => {
      const rest: Record<string, unknown> = { ...node };
      delete rest['@context'];
      return rest;
    }),
  };
}
