import type { CurrencyCode } from '@ferqora/sdk';

export interface StorefrontRuntimeConfig {
  readonly apiBaseUrl: string;
  readonly publishableKey: string;
  readonly defaultCurrency: CurrencyCode;
  readonly defaultLocale: string;
  readonly storeName: string;
}

declare global {
  interface Window {
    __FERQORA_STOREFRONT_CONFIG__?: Partial<StorefrontRuntimeConfig>;
  }
}

const DEFAULT_CONFIG: StorefrontRuntimeConfig = {
  apiBaseUrl: '/api/v1',
  publishableKey: '',
  defaultCurrency: 'USD',
  defaultLocale: 'en-US',
  storeName: 'FERQORA Store',
};

export function readSyncStorefrontConfig(): StorefrontRuntimeConfig {
  const winCfg = typeof window !== 'undefined' ? window.__FERQORA_STOREFRONT_CONFIG__ : undefined;
  const env = import.meta.env as Record<string, string | undefined>;
  return {
    apiBaseUrl: (winCfg?.apiBaseUrl ?? env.VITE_FERQORA_API_BASE_URL ?? DEFAULT_CONFIG.apiBaseUrl).replace(/\/+$/, ''),
    publishableKey: winCfg?.publishableKey ?? env.VITE_FERQORA_PUBLISHABLE_KEY ?? DEFAULT_CONFIG.publishableKey,
    defaultCurrency: (winCfg?.defaultCurrency ?? env.VITE_FERQORA_CURRENCY ?? DEFAULT_CONFIG.defaultCurrency) as CurrencyCode,
    defaultLocale: winCfg?.defaultLocale ?? env.VITE_FERQORA_LOCALE ?? DEFAULT_CONFIG.defaultLocale,
    storeName: winCfg?.storeName ?? env.VITE_FERQORA_STORE_NAME ?? DEFAULT_CONFIG.storeName,
  };
}

/**
 * Resolves runtime configuration: prefers injected window config or build env, and
 * falls back to optional `/storefront-config.json` served by self-hosted deployments.
 */
export async function loadStorefrontConfig(): Promise<StorefrontRuntimeConfig> {
  const initial = readSyncStorefrontConfig();
  if (initial.publishableKey) {
    return initial;
  }
  try {
    const res = await fetch('/storefront-config.json', { headers: { Accept: 'application/json' } });
    if (res.ok) {
      const json = (await res.json()) as Partial<StorefrontRuntimeConfig>;
      return {
        apiBaseUrl: (json.apiBaseUrl ?? initial.apiBaseUrl).replace(/\/+$/, ''),
        publishableKey: json.publishableKey ?? initial.publishableKey,
        defaultCurrency: (json.defaultCurrency ?? initial.defaultCurrency) as CurrencyCode,
        defaultLocale: json.defaultLocale ?? initial.defaultLocale,
        storeName: json.storeName ?? initial.storeName,
      };
    }
  } catch {
    // Optional runtime config file absent — continue with initial config.
  }
  return initial;
}
