import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import { FerqoraApiError, type Cart, type CheckoutConfirmResponse, type CheckoutSession } from '@ferqora/sdk';
import { useStorefront } from '../theme/ThemeContext';
import { formatStorefrontError } from '../../lib/sdk';

interface StoredCartSession {
  readonly cartId: string;
  readonly cartToken: string;
}

export interface ConfirmedOrderReceipt {
  readonly confirmation: CheckoutConfirmResponse;
  readonly quote: CheckoutSession;
  readonly customerEmail: string;
  readonly paymentProvider: string;
  readonly confirmedAt: string;
}

interface CartContextValue {
  readonly cart: Cart | null;
  readonly cartToken: string | null;
  readonly loading: boolean;
  readonly mutating: boolean;
  readonly error: string | null;
  readonly itemCount: number;
  readonly requiresShipping: boolean;
  readonly drawerOpen: boolean;
  readonly lastReceipt: ConfirmedOrderReceipt | null;
  readonly openDrawer: () => void;
  readonly closeDrawer: () => void;
  readonly clearError: () => void;
  readonly refreshCart: () => Promise<Cart | null>;
  readonly addItem: (variantId: string, quantity: number, openCartDrawer?: boolean) => Promise<boolean>;
  readonly updateLineQuantity: (lineId: string, quantity: number) => Promise<boolean>;
  readonly removeLine: (lineId: string) => Promise<boolean>;
  readonly applyCoupon: (code: string) => Promise<{ ok: boolean; error?: string }>;
  readonly removeCoupon: () => Promise<boolean>;
  readonly completeOrderAndResetCart: (receipt: ConfirmedOrderReceipt) => void;
}

const CartContext = createContext<CartContextValue | null>(null);
const RECEIPT_STORAGE_KEY = 'ferqora:sf:last_receipt';

function cartStorageKey(publishableKey: string): string {
  const prefix = publishableKey.slice(0, 12) || 'default';
  return `ferqora:sf:guest_cart:${prefix}`;
}

function readStoredCart(publishableKey: string): StoredCartSession | null {
  try {
    const raw = localStorage.getItem(cartStorageKey(publishableKey));
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<StoredCartSession>;
    if (typeof parsed.cartId === 'string' && typeof parsed.cartToken === 'string' && parsed.cartId && parsed.cartToken) {
      return { cartId: parsed.cartId, cartToken: parsed.cartToken };
    }
  } catch {
    // Ignore storage access restrictions
  }
  return null;
}

function writeStoredCart(publishableKey: string, session: StoredCartSession | null): void {
  try {
    const key = cartStorageKey(publishableKey);
    if (!session) {
      localStorage.removeItem(key);
    } else {
      localStorage.setItem(key, JSON.stringify(session));
    }
  } catch {
    // Ignore storage access restrictions
  }
}

function readStoredReceipt(): ConfirmedOrderReceipt | null {
  try {
    const raw = sessionStorage.getItem(RECEIPT_STORAGE_KEY);
    if (!raw) return null;
    return JSON.parse(raw) as ConfirmedOrderReceipt;
  } catch {
    return null;
  }
}

function writeStoredReceipt(receipt: ConfirmedOrderReceipt | null): void {
  try {
    if (!receipt) {
      sessionStorage.removeItem(RECEIPT_STORAGE_KEY);
    } else {
      sessionStorage.setItem(RECEIPT_STORAGE_KEY, JSON.stringify(receipt));
    }
  } catch {
    // Ignore storage access restrictions
  }
}

export function CartProvider({ children }: { readonly children: React.ReactNode }): React.JSX.Element {
  const { client, config, configReady } = useStorefront();
  const [cart, setCart] = useState<Cart | null>(null);
  const [cartToken, setCartToken] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [mutating, setMutating] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [drawerOpen, setDrawerOpen] = useState<boolean>(false);
  const [lastReceipt, setLastReceipt] = useState<ConfirmedOrderReceipt | null>(() => readStoredReceipt());

  const resetPersistedCart = useCallback(() => {
    setCart(null);
    setCartToken(null);
    writeStoredCart(config.publishableKey, null);
  }, [config.publishableKey]);

  const refreshCart = useCallback(async (): Promise<Cart | null> => {
    if (!configReady) return null;
    const stored = readStoredCart(config.publishableKey);
    if (!stored) {
      setCart(null);
      setCartToken(null);
      setLoading(false);
      return null;
    }
    try {
      const fresh = await client.getCart(stored.cartId, stored.cartToken);
      if (fresh.status !== 'open') {
        resetPersistedCart();
        return null;
      }
      setCart(fresh);
      setCartToken(stored.cartToken);
      return fresh;
    } catch (err) {
      if (err instanceof FerqoraApiError && (err.status === 401 || err.status === 403 || err.status === 404)) {
        resetPersistedCart();
      }
      return null;
    } finally {
      setLoading(false);
    }
  }, [client, config.publishableKey, configReady, resetPersistedCart]);

  useEffect(() => {
    void refreshCart();
  }, [refreshCart]);

  const ensureActiveCart = useCallback(async (): Promise<{ cart: Cart; token: string }> => {
    if (cart && cartToken && cart.status === 'open') {
      return { cart, token: cartToken };
    }
    const stored = readStoredCart(config.publishableKey);
    if (stored) {
      try {
        const existing = await client.getCart(stored.cartId, stored.cartToken);
        if (existing.status === 'open') {
          setCart(existing);
          setCartToken(stored.cartToken);
          return { cart: existing, token: stored.cartToken };
        }
      } catch {
        resetPersistedCart();
      }
    }
    const created = await client.createCart(config.defaultCurrency, config.defaultLocale);
    const token = created.cart_access_token ?? created.cart_token ?? '';
    if (!token) {
      throw new Error('Server did not return a guest cart access token.');
    }
    setCart(created);
    setCartToken(token);
    writeStoredCart(config.publishableKey, { cartId: created.id, cartToken: token });
    return { cart: created, token };
  }, [cart, cartToken, client, config.defaultCurrency, config.defaultLocale, config.publishableKey, resetPersistedCart]);

  const addItem = useCallback(
    async (variantId: string, quantity: number, openCartDrawer = true): Promise<boolean> => {
      setMutating(true);
      setError(null);
      try {
        const { cart: activeCart, token } = await ensureActiveCart();
        try {
          const updated = await client.addCartLine(
            activeCart.id,
            variantId,
            quantity,
            token,
            activeCart.version
          );
          setCart(updated);
          setCartToken(token);
          if (openCartDrawer) setDrawerOpen(true);
          return true;
        } catch (err) {
          // Automatic single retry on optimistic version conflict
          if (err instanceof FerqoraApiError && err.status === 409 && err.error.code === 'CART_VERSION_CONFLICT') {
            const latest = await client.getCart(activeCart.id, token);
            const retried = await client.addCartLine(latest.id, variantId, quantity, token, latest.version);
            setCart(retried);
            if (openCartDrawer) setDrawerOpen(true);
            return true;
          }
          throw err;
        }
      } catch (err) {
        setError(formatStorefrontError(err).message);
        return false;
      } finally {
        setMutating(false);
      }
    },
    [client, ensureActiveCart]
  );

  const updateLineQuantity = useCallback(
    async (lineId: string, quantity: number): Promise<boolean> => {
      if (!cart || !cartToken) return false;
      setMutating(true);
      setError(null);
      try {
        if (quantity <= 0) {
          const updated = await client.removeCartLine(cart.id, lineId, cartToken);
          setCart(updated);
          return true;
        }
        try {
          const updated = await client.updateCartLine(cart.id, lineId, quantity, cartToken, cart.version);
          setCart(updated);
          return true;
        } catch (err) {
          if (err instanceof FerqoraApiError && err.status === 409 && err.error.code === 'CART_VERSION_CONFLICT') {
            const latest = await client.getCart(cart.id, cartToken);
            const retried = await client.updateCartLine(latest.id, lineId, quantity, cartToken, latest.version);
            setCart(retried);
            return true;
          }
          throw err;
        }
      } catch (err) {
        setError(formatStorefrontError(err).message);
        return false;
      } finally {
        setMutating(false);
      }
    },
    [cart, cartToken, client]
  );

  const removeLine = useCallback(
    async (lineId: string): Promise<boolean> => {
      if (!cart || !cartToken) return false;
      setMutating(true);
      setError(null);
      try {
        const updated = await client.removeCartLine(cart.id, lineId, cartToken);
        setCart(updated);
        return true;
      } catch (err) {
        setError(formatStorefrontError(err).message);
        return false;
      } finally {
        setMutating(false);
      }
    },
    [cart, cartToken, client]
  );

  const applyCoupon = useCallback(
    async (code: string): Promise<{ ok: boolean; error?: string }> => {
      if (!cart || !cartToken) {
        return { ok: false, error: 'Add an item to your cart before applying a promotion code.' };
      }
      const trimmed = code.trim();
      if (!trimmed) {
        return { ok: false, error: 'Enter a promotion code.' };
      }
      setMutating(true);
      setError(null);
      try {
        const updated = await client.applyCoupon(cart.id, trimmed, cartToken, cart.version);
        setCart(updated);
        return { ok: true };
      } catch (err) {
        const msg = formatStorefrontError(err).message;
        return { ok: false, error: msg };
      } finally {
        setMutating(false);
      }
    },
    [cart, cartToken, client]
  );

  const removeCoupon = useCallback(async (): Promise<boolean> => {
    if (!cart || !cartToken) return false;
    setMutating(true);
    setError(null);
    try {
      const updated = await client.removeCoupon(cart.id, cartToken);
      setCart(updated);
      return true;
    } catch (err) {
      setError(formatStorefrontError(err).message);
      return false;
    } finally {
      setMutating(false);
    }
  }, [cart, cartToken, client]);

  const completeOrderAndResetCart = useCallback(
    (receipt: ConfirmedOrderReceipt) => {
      setLastReceipt(receipt);
      writeStoredReceipt(receipt);
      resetPersistedCart();
      setDrawerOpen(false);
    },
    [resetPersistedCart]
  );

  const itemCount = useMemo(
    () => (cart ? cart.lines.reduce((acc, line) => acc + line.quantity, 0) : 0),
    [cart]
  );

  const requiresShipping = useMemo(
    () => (cart ? cart.lines.some((line) => line.requires_shipping !== false) : false),
    [cart]
  );

  const value = useMemo<CartContextValue>(
    () => ({
      cart,
      cartToken,
      loading,
      mutating,
      error,
      itemCount,
      requiresShipping,
      drawerOpen,
      lastReceipt,
      openDrawer: () => setDrawerOpen(true),
      closeDrawer: () => setDrawerOpen(false),
      clearError: () => setError(null),
      refreshCart,
      addItem,
      updateLineQuantity,
      removeLine,
      applyCoupon,
      removeCoupon,
      completeOrderAndResetCart,
    }),
    [
      cart,
      cartToken,
      loading,
      mutating,
      error,
      itemCount,
      requiresShipping,
      drawerOpen,
      lastReceipt,
      refreshCart,
      addItem,
      updateLineQuantity,
      removeLine,
      applyCoupon,
      removeCoupon,
      completeOrderAndResetCart,
    ]
  );

  return <CartContext.Provider value={value}>{children}</CartContext.Provider>;
}

export function useCart(): CartContextValue {
  const ctx = useContext(CartContext);
  if (!ctx) {
    throw new Error('useCart must be used inside <CartProvider>');
  }
  return ctx;
}
