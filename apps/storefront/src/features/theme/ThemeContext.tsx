import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import type { Category, FerqoraClient, ThemeConfiguration } from '@ferqora/sdk';
import {
  loadStorefrontConfig,
  readSyncStorefrontConfig,
  type StorefrontRuntimeConfig,
} from '../../lib/config';
import { createStorefrontClient } from '../../lib/sdk';
import {
  applyThemeCssVariables,
  resolveSafeTheme,
  SYSTEM_DEFAULT_THEME,
  type ResolvedThemeTokens,
} from './themeTokens';

interface CachedThemeEnvelope {
  readonly etag: string;
  readonly theme: ThemeConfiguration;
}

interface StorefrontContextValue {
  readonly config: StorefrontRuntimeConfig;
  readonly configReady: boolean;
  readonly client: FerqoraClient;
  readonly theme: ResolvedThemeTokens;
  readonly categories: readonly Category[];
  readonly themeLoading: boolean;
  readonly themeFallbackUsed: boolean;
  readonly refreshTheme: () => Promise<void>;
}

const StorefrontContext = createContext<StorefrontContextValue | null>(null);

function themeCacheKey(config: StorefrontRuntimeConfig): string {
  const prefix = config.publishableKey.slice(0, 12) || 'anon';
  return `ferqora:sf:theme:${prefix}:${config.defaultLocale}`;
}

function readCachedTheme(config: StorefrontRuntimeConfig): CachedThemeEnvelope | null {
  try {
    const raw = sessionStorage.getItem(themeCacheKey(config));
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<CachedThemeEnvelope>;
    if (typeof parsed.etag === 'string' && parsed.theme && typeof parsed.theme === 'object') {
      return { etag: parsed.etag, theme: parsed.theme };
    }
  } catch {
    // Ignore storage failures in restricted browsing modes.
  }
  return null;
}

function writeCachedTheme(config: StorefrontRuntimeConfig, envelope: CachedThemeEnvelope): void {
  try {
    sessionStorage.setItem(themeCacheKey(config), JSON.stringify(envelope));
  } catch {
    // Ignore quota or privacy mode errors.
  }
}

export function StorefrontProvider({
  children,
  initialConfig,
  clientOverride,
}: {
  readonly children: React.ReactNode;
  readonly initialConfig?: StorefrontRuntimeConfig;
  readonly clientOverride?: FerqoraClient;
}): React.JSX.Element {
  const [config, setConfig] = useState<StorefrontRuntimeConfig>(
    () => initialConfig ?? readSyncStorefrontConfig()
  );
  const [configReady, setConfigReady] = useState<boolean>(
    () => Boolean(initialConfig || clientOverride || readSyncStorefrontConfig().publishableKey)
  );
  const [theme, setTheme] = useState<ResolvedThemeTokens>(() => ({
    ...SYSTEM_DEFAULT_THEME,
    brandName: (initialConfig ?? readSyncStorefrontConfig()).storeName,
  }));
  const [categories, setCategories] = useState<readonly Category[]>([]);
  const [themeLoading, setThemeLoading] = useState<boolean>(true);
  const [themeFallbackUsed, setThemeFallbackUsed] = useState<boolean>(false);

  useEffect(() => {
    if (initialConfig || clientOverride) {
      setConfigReady(true);
      return;
    }
    let active = true;
    void loadStorefrontConfig().then((loaded) => {
      if (!active) return;
      setConfig(loaded);
      setConfigReady(true);
    });
    return () => {
      active = false;
    };
  }, [initialConfig, clientOverride]);

  const client = useMemo(
    () => clientOverride ?? createStorefrontClient(config),
    [clientOverride, config]
  );

  const refreshTheme = useCallback(async () => {
    if (!configReady) return;
    if (!clientOverride && !config.publishableKey) {
      const fallback = resolveSafeTheme(null, config.storeName);
      setTheme(fallback);
      applyThemeCssVariables(fallback);
      setThemeFallbackUsed(true);
      setThemeLoading(false);
      return;
    }

    setThemeLoading(true);
    const cached = readCachedTheme(config);
    try {
      const [themeResult, catResult] = await Promise.allSettled([
        client.storefrontGetActiveThemeWithCache({
          locale: config.defaultLocale,
          ifNoneMatch: cached?.etag,
        }),
        client.listCategories({ limit: 50 }),
      ]);

      if (themeResult.status === 'fulfilled') {
        const res = themeResult.value;
        if (res.notModified && cached) {
          const resolved = resolveSafeTheme(cached.theme, config.storeName);
          setTheme(resolved);
          applyThemeCssVariables(resolved);
          setThemeFallbackUsed(resolved.isSystemDefault);
        } else if (!res.notModified) {
          const resolved = resolveSafeTheme(res.theme, config.storeName);
          setTheme(resolved);
          applyThemeCssVariables(resolved);
          setThemeFallbackUsed(resolved.isSystemDefault);
          if (res.etag) {
            writeCachedTheme(config, { etag: res.etag, theme: res.theme });
          }
        }
      } else {
        const fallback = resolveSafeTheme(cached?.theme ?? null, config.storeName);
        setTheme(fallback);
        applyThemeCssVariables(fallback);
        setThemeFallbackUsed(true);
      }

      if (catResult.status === 'fulfilled') {
        setCategories(catResult.value.items);
      }
    } finally {
      setThemeLoading(false);
    }
  }, [client, clientOverride, config, configReady]);

  useEffect(() => {
    void refreshTheme();
  }, [refreshTheme]);

  useEffect(() => {
    applyThemeCssVariables(theme);
  }, [theme]);

  const value = useMemo<StorefrontContextValue>(
    () => ({
      config,
      configReady,
      client,
      theme,
      categories,
      themeLoading,
      themeFallbackUsed,
      refreshTheme,
    }),
    [config, configReady, client, theme, categories, themeLoading, themeFallbackUsed, refreshTheme]
  );

  return <StorefrontContext.Provider value={value}>{children}</StorefrontContext.Provider>;
}

export function useStorefront(): StorefrontContextValue {
  const ctx = useContext(StorefrontContext);
  if (!ctx) {
    throw new Error('useStorefront must be used inside <StorefrontProvider>');
  }
  return ctx;
}
