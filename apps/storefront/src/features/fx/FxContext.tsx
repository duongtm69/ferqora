import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import type {
  CurrencyCode,
  DisplayFxConversionPreview,
  Money,
  StorefrontFxCapabilities,
} from '@ferqora/sdk';
import { convertMoneyWithExactRate } from '@ferqora/sdk';
import { useStorefront } from '../theme/ThemeContext';

const DISPLAY_CURRENCY_STORAGE_KEY = 'ferqora.sf.display_currency.v1';

export interface FxContextValue {
  readonly capabilities: StorefrontFxCapabilities | null;
  readonly baseCurrency: CurrencyCode;
  readonly displayCurrency: CurrencyCode;
  readonly transactionCurrency: CurrencyCode;
  readonly displayConversionEnabled: boolean;
  readonly transactionConversionEnabled: boolean;
  readonly allowedDisplayCurrencies: readonly string[];
  readonly allowedTransactionCurrencies: readonly string[];
  readonly activeDisplayPreview: DisplayFxConversionPreview | null;
  readonly setDisplayCurrency: (currency: CurrencyCode) => void;
  readonly formatIndicativeEstimate: (source: Money) => {
    readonly converted: Money;
    readonly rateDirectionLabel: string;
    readonly rateTimestamp: string;
    readonly provenanceTag: string;
    readonly isIndicativeOnly: true;
  } | null;
}

const DEFAULT_CAPABILITIES: StorefrontFxCapabilities = {
  base_currency: 'USD',
  allowed_display_currencies: ['USD'],
  allowed_transaction_currencies: ['USD'],
  display_conversion_enabled: false,
  transaction_conversion_enabled: false,
  rounding_mode: 'half_even',
  spread_bps: 0,
  fixed_fee_minor: 0,
  fixed_fee_currency: null,
  proportional_fee_bps: 0,
  fee_recipient: 'none',
  policy_version: 1,
  locale_switch_never_converts_currency: true,
  display_conversion_is_indicative_only: true,
};

const FxContext = createContext<FxContextValue>({
  capabilities: DEFAULT_CAPABILITIES,
  baseCurrency: 'USD',
  displayCurrency: 'USD',
  transactionCurrency: 'USD',
  displayConversionEnabled: false,
  transactionConversionEnabled: false,
  allowedDisplayCurrencies: ['USD'],
  allowedTransactionCurrencies: ['USD'],
  activeDisplayPreview: null,
  setDisplayCurrency: () => undefined,
  formatIndicativeEstimate: () => null,
});

export function FxProvider({ children }: { readonly children: React.ReactNode }): React.JSX.Element {
  const { client, configReady } = useStorefront();
  const [capabilities, setCapabilities] = useState<StorefrontFxCapabilities>(DEFAULT_CAPABILITIES);
  const [displayCurrency, setDisplayCurrencyState] = useState<CurrencyCode>(() => {
    if (typeof window !== 'undefined') {
      const saved = window.localStorage.getItem(DISPLAY_CURRENCY_STORAGE_KEY);
      if (saved && saved.trim()) {
        return saved.trim().toUpperCase();
      }
    }
    return 'USD';
  });
  const [activeDisplayPreview, setActiveDisplayPreview] =
    useState<DisplayFxConversionPreview | null>(null);

  useEffect(() => {
    if (!configReady) return;
    let active = true;
    if (typeof client.storefrontGetFxCapabilities === 'function') {
      client
        .storefrontGetFxCapabilities()
        .then((caps) => {
          if (!active) return;
          setCapabilities(caps);
          setDisplayCurrencyState((prev) => {
            if (
              caps.display_conversion_enabled &&
              caps.allowed_display_currencies.includes(prev)
            ) {
              return prev;
            }
            return caps.base_currency;
          });
        })
        .catch(() => {
          // Keep safe default capabilities if FX endpoint is unavailable in older mock tests
        });
    }
    return () => {
      active = false;
    };
  }, [client, configReady]);

  useEffect(() => {
    let active = true;
    if (
      !configReady ||
      !capabilities.display_conversion_enabled ||
      displayCurrency === capabilities.base_currency ||
      typeof client.storefrontPreviewDisplayFxConversion !== 'function'
    ) {
      setActiveDisplayPreview(null);
      return;
    }

    client
      .storefrontPreviewDisplayFxConversion({
        source_currency: capabilities.base_currency,
        source_amount_minor: 10000,
        target_currency: displayCurrency,
      })
      .then((preview) => {
        if (!active) return;
        setActiveDisplayPreview(preview);
      })
      .catch(() => {
        if (!active) return;
        setActiveDisplayPreview(null);
      });

    return () => {
      active = false;
    };
  }, [
    capabilities.base_currency,
    capabilities.display_conversion_enabled,
    client,
    configReady,
    displayCurrency,
  ]);

  const setDisplayCurrency = useCallback(
    (next: CurrencyCode) => {
      const normalized = next.trim().toUpperCase();
      if (
        normalized !== capabilities.base_currency &&
        (!capabilities.display_conversion_enabled ||
          !capabilities.allowed_display_currencies.includes(normalized))
      ) {
        return;
      }
      setDisplayCurrencyState(normalized);
      if (typeof window !== 'undefined') {
        window.localStorage.setItem(DISPLAY_CURRENCY_STORAGE_KEY, normalized);
      }
    },
    [
      capabilities.allowed_display_currencies,
      capabilities.base_currency,
      capabilities.display_conversion_enabled,
    ]
  );

  const formatIndicativeEstimate = useCallback(
    (source: Money) => {
      if (
        !capabilities.display_conversion_enabled ||
        displayCurrency === source.currency ||
        !activeDisplayPreview ||
        activeDisplayPreview.base_currency !== source.currency ||
        activeDisplayPreview.display_currency !== displayCurrency
      ) {
        return null;
      }
      try {
        const converted = convertMoneyWithExactRate(
          source,
          displayCurrency,
          activeDisplayPreview.effective_rate_str,
          capabilities.rounding_mode
        );
        return {
          converted,
          rateDirectionLabel: `1 ${activeDisplayPreview.base_currency} = ${activeDisplayPreview.effective_rate_str} ${activeDisplayPreview.display_currency}`,
          rateTimestamp: activeDisplayPreview.rate_timestamp,
          provenanceTag: activeDisplayPreview.provenance_tag,
          isIndicativeOnly: true as const,
        };
      } catch {
        return null;
      }
    },
    [
      activeDisplayPreview,
      capabilities.display_conversion_enabled,
      capabilities.rounding_mode,
      displayCurrency,
    ]
  );

  const value = useMemo<FxContextValue>(
    () => ({
      capabilities,
      baseCurrency: capabilities.base_currency,
      displayCurrency,
      transactionCurrency: capabilities.base_currency,
      displayConversionEnabled: capabilities.display_conversion_enabled,
      transactionConversionEnabled: capabilities.transaction_conversion_enabled,
      allowedDisplayCurrencies: capabilities.allowed_display_currencies,
      allowedTransactionCurrencies: capabilities.allowed_transaction_currencies,
      activeDisplayPreview,
      setDisplayCurrency,
      formatIndicativeEstimate,
    }),
    [activeDisplayPreview, capabilities, displayCurrency, formatIndicativeEstimate, setDisplayCurrency]
  );

  return <FxContext.Provider value={value}>{children}</FxContext.Provider>;
}

export function useFx(): FxContextValue {
  return useContext(FxContext);
}
