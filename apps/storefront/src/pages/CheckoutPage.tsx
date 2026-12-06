import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { AlertTriangle, CreditCard, Download, Landmark, Lock, RefreshCw, ShieldCheck, Truck } from 'lucide-react';
import type {
  Address,
  CheckoutConfirmResponse,
  CheckoutSession,
  GeographySubdivision,
  PaymentProviderCode,
  StorefrontPaymentConfig,
  StorefrontShippingQuotes,
} from '@ferqora/sdk';
import { ISO3166_COUNTRIES, isValidIso3166CountryCode, lookupCountry } from '@ferqora/sdk';
import { useCart } from '../features/cart/CartContext';
import { useStorefront } from '../features/theme/ThemeContext';
import { useI18n } from '../features/i18n/I18nContext';
import { useFx } from '../features/fx/FxContext';
import { PromotionCodeInput } from '../components/PromotionCodeInput';
import { StripePaymentForm } from '../components/StripePaymentForm';
import { EmptyState } from '../components/States';
import { formatMoney } from '../lib/money';
import { formatStorefrontError } from '../lib/sdk';
import { applySeoMetadata } from '../lib/seo';

function generateIdempotencyKey(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return `sf-chk-${crypto.randomUUID()}`;
  }
  return `sf-chk-${Date.now()}-${Math.random().toString(36).slice(2, 12)}`;
}

const DEFAULT_ADDRESS: Address = {
  recipient_name: '',
  line1: '',
  line2: '',
  city: '',
  region_code: '',
  postal_code: '',
  country_code: 'US',
  phone: '',
};

export default function CheckoutPage(): React.JSX.Element {
  const navigate = useNavigate();
  const { client, config, theme } = useStorefront();
  const { locale, storeTimezone, customerTimezone, t } = useI18n();
  const {
    baseCurrency,
    displayCurrency,
    displayConversionEnabled,
    formatIndicativeEstimate,
  } = useFx();
  const {
    cart,
    cartToken,
    loading: cartLoading,
    mutating: cartMutating,
    requiresShipping,
    applyCoupon,
    removeCoupon,
    completeOrderAndResetCart,
  } = useCart();

  const [email, setEmail] = useState('');
  const [address, setAddress] = useState<Address>(DEFAULT_ADDRESS);
  const [useSeparateBilling, setUseSeparateBilling] = useState(false);
  const [billingAddress, setBillingAddress] = useState<Address>(DEFAULT_ADDRESS);
  const [subdivisions, setSubdivisions] = useState<readonly GeographySubdivision[]>([]);
  const [shippingQuotes, setShippingQuotes] = useState<StorefrontShippingQuotes | null>(null);
  const [selectedMethodId, setSelectedMethodId] = useState<string | null>(null);
  const [quote, setQuote] = useState<CheckoutSession | null>(null);
  const [paymentProvider, setPaymentProvider] = useState<PaymentProviderCode>('stripe_v1');
  const [paymentConfig, setPaymentConfig] = useState<StorefrontPaymentConfig | null>(null);
  // Kept strictly in React memory — NEVER written to localStorage, sessionStorage, or URLs
  const [pendingStripeSession, setPendingStripeSession] = useState<{
    confirmation: CheckoutConfirmResponse;
    quote: CheckoutSession;
    publishableKey: string;
    clientSecret: string;
  } | null>(null);

  const [quoting, setQuoting] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [staleNotice, setStaleNotice] = useState<string | null>(null);

  const normalizedCountryCode = address.country_code.trim().toUpperCase();
  const countryMeta = lookupCountry(normalizedCountryCode);
  const postalRequired = (countryMeta?.postal_code_requirement ?? 'required') === 'required';
  const postalNotUsed = countryMeta?.postal_code_requirement === 'not_used';
  const subdivisionNotUsed = countryMeta?.subdivision_requirement === 'not_used';
  const subdivisionLabel =
    normalizedCountryCode === 'US'
      ? 'State'
      : normalizedCountryCode === 'CA'
        ? 'Province / Territory'
        : normalizedCountryCode === 'JP'
          ? 'Prefecture'
          : normalizedCountryCode === 'VN'
            ? 'Province / Municipality'
            : normalizedCountryCode === 'AE'
              ? 'Emirate'
              : normalizedCountryCode === 'FR'
                ? 'Region / Department'
                : normalizedCountryCode === 'GB'
                  ? 'Nation / County'
                  : 'State / Province / Region';
  const postalLabel =
    normalizedCountryCode === 'US'
      ? 'ZIP Code'
      : normalizedCountryCode === 'GB' || normalizedCountryCode === 'AU'
        ? 'Postcode'
        : normalizedCountryCode === 'IE'
          ? 'Eircode (Optional)'
          : postalNotUsed
            ? 'Postal Code (Not Used)'
            : postalRequired
              ? 'Postal Code'
              : 'Postal Code (Optional)';

  // Load ISO 3166-2 subdivisions when a valid ISO country is selected; NEVER mutate cart currency!
  useEffect(() => {
    let active = true;
    if (
      isValidIso3166CountryCode(normalizedCountryCode) &&
      typeof client.listGeographySubdivisions === 'function'
    ) {
      client
        .listGeographySubdivisions(normalizedCountryCode, { locale })
        .then((res) => {
          if (active) setSubdivisions(res.items ?? []);
        })
        .catch(() => {
          if (active) setSubdivisions([]);
        });
    } else {
      setSubdivisions([]);
    }
    return () => {
      active = false;
    };
  }, [client, locale, normalizedCountryCode]);

  // Stable idempotency key per (checkoutId + quoteFingerprint + provider) prevents duplicate orders on double-submit
  const idemRef = useRef<{ signature: string; key: string } | null>(null);

  useEffect(() => {
    let active = true;
    if (typeof client.getStorefrontPaymentConfig === 'function') {
      client
        .getStorefrontPaymentConfig()
        .then((cfg) => {
          if (active) setPaymentConfig(cfg);
        })
        .catch(() => {
          // Graceful fallback if endpoint unavailable in older mock harnesses
        });
    }
    return () => {
      active = false;
    };
  }, [client]);

  useEffect(() => {
    applySeoMetadata({
      title: `Checkout — ${theme.brandName}`,
      description: 'Server-authoritative guest checkout.',
      canonicalPath: '/checkout',
    });
  }, [theme.brandName]);

  const sanitizeAddressPayload = useCallback((src: Address): Address => {
    const cc = src.country_code.trim().toUpperCase();
    const region = src.region_code?.trim().toUpperCase() || undefined;
    const subCode = src.subdivision_code?.trim().toUpperCase() || undefined;
    const postal = src.postal_code?.trim() || undefined;
    return {
      recipient_name: src.recipient_name.trim(),
      company: src.company?.trim() || undefined,
      line1: src.line1.trim(),
      line2: src.line2?.trim() || undefined,
      dependent_locality: src.dependent_locality?.trim() || undefined,
      city: src.city.trim(),
      region_code: region,
      subdivision_code: subCode ?? (region && region.includes('-') ? region : undefined),
      postal_code: postal ?? '',
      country_code: cc,
      delivery_instructions: src.delivery_instructions?.trim() || undefined,
      phone: src.phone?.trim() || undefined,
    };
  }, []);

  const cleanAddress = useCallback((): Address | undefined => {
    if (!requiresShipping) return undefined;
    return sanitizeAddressPayload(address);
  }, [address, requiresShipping, sanitizeAddressPayload]);

  const cleanBillingAddress = useCallback((): Address | undefined => {
    if (!useSeparateBilling) return undefined;
    return sanitizeAddressPayload(billingAddress);
  }, [billingAddress, sanitizeAddressPayload, useSeparateBilling]);

  const validateBeforeQuote = (): string | null => {
    const trimmedEmail = email.trim();
    if (!trimmedEmail || !trimmedEmail.includes('@')) {
      return 'Enter a valid email address for order confirmation.';
    }
    if (requiresShipping) {
      const cc = address.country_code.trim().toUpperCase();
      if (!isValidIso3166CountryCode(cc)) {
        return 'Select a valid 2-letter ISO 3166-1 country/territory code (e.g. US, GB, DE, HK, VN).';
      }
      const meta = lookupCountry(cc);
      const needsPostal = (meta?.postal_code_requirement ?? 'required') === 'required';
      if (!address.recipient_name.trim() || !address.line1.trim() || !address.city.trim()) {
        return 'Complete required recipient name, street address, and city/locality fields.';
      }
      if (needsPostal && !(address.postal_code ?? '').trim()) {
        return `Postal code is required for deliveries to ${meta?.official_name_en ?? cc}.`;
      }
    }
    if (useSeparateBilling) {
      const bcc = billingAddress.country_code.trim().toUpperCase();
      if (!isValidIso3166CountryCode(bcc)) {
        return 'Select a valid ISO 3166-1 country code for your billing address.';
      }
      if (!billingAddress.recipient_name.trim() || !billingAddress.line1.trim() || !billingAddress.city.trim()) {
        return 'Complete required billing address fields or uncheck separate billing address.';
      }
    }
    return null;
  };

  const fetchShippingAndQuote = useCallback(
    async (preferredMethodId?: string | null, preserveStaleNotice = false) => {
      if (!cart || !cartToken) return;
      const validationError = validateBeforeQuote();
      if (validationError) {
        setError(validationError);
        return;
      }

      setQuoting(true);
      setError(null);
      try {
        const shipAddr = cleanAddress();
        let chosenMethodId: string | null | undefined = preferredMethodId ?? selectedMethodId;

        if (requiresShipping && shipAddr) {
          const sq = await client.quoteShippingOptions(
            {
              cart_id: cart.id,
              shipping_address: shipAddr,
              selected_method_id: chosenMethodId ?? undefined,
            },
            cartToken
          );
          setShippingQuotes(sq);
          chosenMethodId = sq.selected_quote?.method_id ?? sq.eligible_quotes[0]?.method_id ?? null;
          setSelectedMethodId(chosenMethodId);
        } else {
          setShippingQuotes(null);
          chosenMethodId = null;
          setSelectedMethodId(null);
        }

        const session = await client.quoteCheckout(
          {
            cart_id: cart.id,
            customer_email: email.trim(),
            shipping_address: shipAddr,
            billing_address: cleanBillingAddress(),
            shipping_method_id: chosenMethodId ?? undefined,
          },
          cartToken
        );
        setQuote(session);
        if (!preserveStaleNotice) {
          setStaleNotice(null);
        }
      } catch (err) {
        setError(formatStorefrontError(err).message);
      } finally {
        setQuoting(false);
      }
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [cart, cartToken, cleanAddress, client, email, requiresShipping, selectedMethodId]
  );

  // If cart version changes (e.g. coupon applied/removed) while a quote exists, re-quote automatically
  const cartVersion = cart?.version;
  const hasQuote = Boolean(quote);
  useEffect(() => {
    if (hasQuote && cartVersion !== undefined) {
      void fetchShippingAndQuote(selectedMethodId);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [cartVersion]);

  const handleSelectShippingMethod = async (methodId: string) => {
    setSelectedMethodId(methodId);
    await fetchShippingAndQuote(methodId);
  };

  const handleConfirmOrder = async () => {
    if (!cart || !cartToken || !quote) return;
    setConfirming(true);
    setError(null);
    setStaleNotice(null);

    const signature = `${quote.id}:${quote.quote_fingerprint}:${paymentProvider}`;
    if (!idemRef.current || idemRef.current.signature !== signature) {
      idemRef.current = { signature, key: generateIdempotencyKey() };
    }

    try {
      const confirmation = await client.confirmCheckout(
        quote.id,
        idemRef.current.key,
        {
          quote_fingerprint: quote.quote_fingerprint,
          payment_provider: paymentProvider,
          return_url: typeof window !== 'undefined' ? `${window.location.origin}/order-confirmation` : undefined,
        },
        cartToken
      );

      const stripePk =
        confirmation.stripe_publishable_key ?? paymentConfig?.stripe_publishable_key ?? null;
      const clientSecret = confirmation.provider_client_secret ?? null;
      const isRealStripeElementFlow =
        paymentProvider === 'stripe_v1' &&
        Boolean(stripePk) &&
        Boolean(clientSecret) &&
        !clientSecret!.startsWith('pi_sbx_');

      if (isRealStripeElementFlow && stripePk && clientSecret) {
        // Keep client_secret strictly in memory and mount Stripe Payment Element
        setPendingStripeSession({
          confirmation,
          quote,
          publishableKey: stripePk,
          clientSecret,
        });
        return;
      }

      completeOrderAndResetCart({
        confirmation,
        quote,
        customerEmail: email.trim(),
        paymentProvider,
        confirmedAt: new Date().toISOString(),
      });
      navigate('/order-confirmation', { replace: true });
    } catch (err) {
      const formatted = formatStorefrontError(err);
      if (
        formatted.code === 'STALE_QUOTE' ||
        formatted.code === 'QUOTE_FINGERPRINT_MISMATCH' ||
        formatted.code === 'CHECKOUT_QUOTE_EXPIRED' ||
        formatted.status === 409
      ) {
        // Price, promotion, tax, or shipping changed on the server — re-quote and require explicit re-confirmation!
        idemRef.current = null;
        setStaleNotice(
          'Pricing or cart details changed since your previous quote. We refreshed your authoritative total below — please review and confirm again.'
        );
        await fetchShippingAndQuote(selectedMethodId, true);
      } else {
        setError(formatted.message);
      }
    } finally {
      setConfirming(false);
    }
  };

  if (cartLoading) {
    return (
      <div className="sf-card" aria-busy="true">
        <div className="sf-skeleton" style={{ height: 28, width: 200, marginBottom: 16 }} />
        <div className="sf-skeleton" style={{ height: 180, width: '100%' }} />
      </div>
    );
  }

  if (!cart || cart.lines.length === 0) {
    return (
      <EmptyState
        title="Your cart is empty"
        description="Add at least one product to your cart before starting checkout."
        action={
          <Link to="/products" className="sf-btn sf-btn-primary">
            Browse products
          </Link>
        }
      />
    );
  }

  return (
    <div>
      <nav className="sf-breadcrumbs" aria-label="Breadcrumb">
        <Link to="/">Home</Link>
        <span aria-hidden="true">/</span>
        <Link to="/cart">Cart</Link>
        <span aria-hidden="true">/</span>
        <span aria-current="page">Checkout</span>
      </nav>

      <h1 style={{ fontSize: 'clamp(24px, 3vw, 32px)', marginBottom: 12 }}>{t('checkout.heading')}</h1>

      <div
        className="sf-alert sf-alert-info"
        style={{ marginBottom: 18, fontSize: 13, display: 'flex', flexDirection: 'column', gap: 4 }}
        data-testid="checkout-localization-notice"
      >
        <span>{t('checkout.currencyNotice', { currency: cart.currency })}</span>
        <span>{t('checkout.timezoneNotice', { customerTz: customerTimezone, storeTz: storeTimezone })}</span>
      </div>

      {staleNotice ? (
        <div className="sf-alert sf-alert-warning" role="alert" style={{ marginBottom: 18 }} data-testid="stale-quote-banner">
          <AlertTriangle size={18} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
          <span>{staleNotice}</span>
        </div>
      ) : null}

      {error ? (
        <div className="sf-alert sf-alert-error" role="alert" style={{ marginBottom: 18 }} data-testid="checkout-error">
          {error}
        </div>
      ) : null}

      <div className="sf-split-layout">
        <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
          {/* Step 1: Contact & Address */}
          <section className="sf-card" aria-labelledby="chk-contact-heading">
            <h2 id="chk-contact-heading" style={{ fontSize: 18, marginBottom: 14 }}>
              1. Contact {requiresShipping ? '& Shipping Address' : '(Digital Delivery)'}
            </h2>

            <div className="sf-form-grid">
              <div className="sf-field">
                <label htmlFor="chk-email">Email address *</label>
                <input
                  id="chk-email"
                  name="email"
                  type="email"
                  required
                  className="sf-input"
                  placeholder="alex@example.com"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  autoComplete="email"
                />
              </div>

              {requiresShipping ? (
                <>
                  <div className="sf-field">
                    <label htmlFor="chk-name">Recipient full name *</label>
                    <input
                      id="chk-name"
                      name="recipient_name"
                      type="text"
                      required
                      className="sf-input"
                      placeholder="Alex Mercer"
                      value={address.recipient_name}
                      onChange={(e) => setAddress({ ...address, recipient_name: e.target.value })}
                      autoComplete="name"
                    />
                  </div>

                  <div className="sf-field">
                    <label htmlFor="chk-line1">Street address *</label>
                    <input
                      id="chk-line1"
                      name="line1"
                      type="text"
                      required
                      className="sf-input"
                      placeholder="742 Evergreen Terrace"
                      value={address.line1}
                      onChange={(e) => setAddress({ ...address, line1: e.target.value })}
                      autoComplete="address-line1"
                    />
                  </div>

                  <div className="sf-form-grid sf-form-grid-2">
                    <div className="sf-field">
                      <label htmlFor="chk-city">City / Locality *</label>
                      <input
                        id="chk-city"
                        name="city"
                        type="text"
                        required
                        className="sf-input"
                        placeholder={normalizedCountryCode === 'VN' ? 'Ho Chi Minh City' : 'San Francisco'}
                        value={address.city}
                        onChange={(e) => setAddress({ ...address, city: e.target.value })}
                        autoComplete="address-level2"
                      />
                    </div>
                    <div className="sf-field">
                      <label htmlFor="chk-region">{subdivisionLabel}</label>
                      <input
                        id="chk-region"
                        name="region_code"
                        type="text"
                        list="iso3166-2-subdivisions"
                        className="sf-input"
                        placeholder={
                          subdivisionNotUsed
                            ? 'Optional / not required'
                            : normalizedCountryCode === 'VN'
                              ? 'VN-SG'
                              : 'CA'
                        }
                        value={address.region_code ?? ''}
                        onChange={(e) => {
                          setAddress({ ...address, region_code: e.target.value });
                          setQuote(null);
                        }}
                        autoComplete="address-level1"
                      />
                      <datalist id="iso3166-2-subdivisions">
                        {subdivisions.slice(0, 120).map((s) => (
                          <option key={s.code} value={s.code}>
                            {s.display_name} ({s.subdivision_kind})
                          </option>
                        ))}
                      </datalist>
                    </div>
                  </div>

                  <div className="sf-form-grid sf-form-grid-2">
                    <div className="sf-field">
                      <label htmlFor="chk-dep-locality">
                        {normalizedCountryCode === 'VN' ? 'Ward / Commune (Optional)' : 'Dependent Locality / Ward (Optional)'}
                      </label>
                      <input
                        id="chk-dep-locality"
                        name="dependent_locality"
                        type="text"
                        className="sf-input"
                        placeholder={normalizedCountryCode === 'VN' ? 'Phường Bến Nghé' : 'Sub-locality or neighborhood'}
                        value={address.dependent_locality ?? ''}
                        onChange={(e) => setAddress({ ...address, dependent_locality: e.target.value })}
                      />
                    </div>
                    <div className="sf-field">
                      <label htmlFor="chk-phone">Contact Phone (International, Optional)</label>
                      <input
                        id="chk-phone"
                        name="phone"
                        type="tel"
                        className="sf-input"
                        placeholder="+1 415 555 0100"
                        value={address.phone ?? ''}
                        onChange={(e) => setAddress({ ...address, phone: e.target.value })}
                        autoComplete="tel"
                      />
                    </div>
                  </div>

                  <div className="sf-form-grid sf-form-grid-2">
                    <div className="sf-field">
                      <label htmlFor="chk-postal">
                        {postalLabel}
                        {postalRequired ? ' *' : ''}
                      </label>
                      <input
                        id="chk-postal"
                        name="postal_code"
                        type="text"
                        required={postalRequired}
                        className="sf-input"
                        placeholder={postalNotUsed ? 'Not required for this destination' : '94107'}
                        value={address.postal_code ?? ''}
                        onChange={(e) => setAddress({ ...address, postal_code: e.target.value })}
                        autoComplete="postal-code"
                      />
                    </div>
                    <div className="sf-field">
                      <label htmlFor="chk-country">Country / Territory (ISO-2) *</label>
                      <input
                        id="chk-country"
                        name="country_code"
                        type="text"
                        list="iso3166-1-countries"
                        required
                        maxLength={2}
                        className="sf-input"
                        placeholder="US"
                        value={address.country_code}
                        onChange={(e) => {
                          // Changing destination country invalidates existing quote and NEVER alters transaction currency
                          setAddress({
                            ...address,
                            country_code: e.target.value.toUpperCase(),
                            region_code: '',
                            subdivision_code: undefined,
                          });
                          setQuote(null);
                          setShippingQuotes(null);
                        }}
                        autoComplete="country"
                      />
                      <datalist id="iso3166-1-countries">
                        {ISO3166_COUNTRIES.map((c) => (
                          <option key={c.alpha2} value={c.alpha2}>
                            {c.official_name_en} ({c.alpha2})
                          </option>
                        ))}
                      </datalist>
                    </div>
                  </div>

                  <div style={{ fontSize: 12, color: 'var(--sf-text-secondary)' }} data-testid="currency-lock-notice">
                    Transaction currency remains <strong>{cart.currency}</strong> regardless of destination country selection.
                  </div>

                  <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 13 }}>
                    <input
                      type="checkbox"
                      checked={useSeparateBilling}
                      onChange={(e) => setUseSeparateBilling(e.target.checked)}
                      data-testid="separate-billing-toggle"
                    />
                    Use a separate billing address
                  </label>

                  {useSeparateBilling ? (
                    <div className="sf-form-grid" style={{ padding: 12, border: '1px solid var(--sf-border)', borderRadius: 8 }} data-testid="billing-address-section">
                      <strong style={{ fontSize: 14 }}>Billing Address</strong>
                      <div className="sf-form-grid sf-form-grid-2">
                        <input
                          id="chk-bill-name"
                          className="sf-input"
                          placeholder="Billing recipient name *"
                          value={billingAddress.recipient_name}
                          onChange={(e) => setBillingAddress({ ...billingAddress, recipient_name: e.target.value })}
                        />
                        <input
                          id="chk-bill-country"
                          className="sf-input"
                          maxLength={2}
                          placeholder="Billing Country ISO-2 *"
                          value={billingAddress.country_code}
                          onChange={(e) => setBillingAddress({ ...billingAddress, country_code: e.target.value.toUpperCase() })}
                        />
                      </div>
                      <div className="sf-form-grid sf-form-grid-2">
                        <input
                          id="chk-bill-line1"
                          className="sf-input"
                          placeholder="Billing street line 1 *"
                          value={billingAddress.line1}
                          onChange={(e) => setBillingAddress({ ...billingAddress, line1: e.target.value })}
                        />
                        <input
                          id="chk-bill-city"
                          className="sf-input"
                          placeholder="Billing city *"
                          value={billingAddress.city}
                          onChange={(e) => setBillingAddress({ ...billingAddress, city: e.target.value })}
                        />
                      </div>
                      <input
                        id="chk-bill-postal"
                        className="sf-input"
                        placeholder="Billing postal code (optional where not used)"
                        value={billingAddress.postal_code ?? ''}
                        onChange={(e) => setBillingAddress({ ...billingAddress, postal_code: e.target.value })}
                      />
                    </div>
                  ) : null}
                </>
              ) : (
                <div className="sf-alert sf-alert-info" data-testid="digital-shipping-skipped">
                  <Download size={18} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
                  <span>
                    Your cart contains only digital products. Physical shipping is automatically skipped.
                  </span>
                </div>
              )}

              <div>
                <button
                  type="button"
                  className="sf-btn sf-btn-primary"
                  disabled={quoting || cartMutating}
                  onClick={() => void fetchShippingAndQuote()}
                  data-testid="calculate-quote-btn"
                >
                  <RefreshCw size={15} aria-hidden="true" />
                  {quoting
                    ? 'Calculating authoritative quote...'
                    : quote
                      ? 'Recalculate Shipping & Tax Quote'
                      : requiresShipping
                        ? 'Calculate Shipping & Tax Quote'
                        : 'Calculate Authoritative Tax & Total'}
                </button>
              </div>
            </div>
          </section>

          {/* Step 2: Shipping Options (when physical) */}
          {requiresShipping && shippingQuotes ? (
            <section className="sf-card" aria-labelledby="chk-shipping-heading">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 14 }}>
                <Truck size={18} aria-hidden="true" />
                <h2 id="chk-shipping-heading" style={{ fontSize: 18 }}>
                  2. Shipping Method
                </h2>
              </div>

              {shippingQuotes.eligible_quotes.length === 0 ? (
                <div className="sf-alert sf-alert-warning" role="alert">
                  No shipping methods are available for this destination address. Please verify your country/region.
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }} role="radiogroup" aria-label="Shipping method">
                  {shippingQuotes.eligible_quotes.map((opt) => {
                    const selected = selectedMethodId === opt.method_id;
                    return (
                      <label
                        key={opt.method_id}
                        className={`sf-radio-card ${selected ? 'sf-radio-card-selected' : ''}`}
                        data-testid={`shipping-option-${opt.method_code}`}
                      >
                        <div style={{ display: 'flex', gap: 10, alignItems: 'flex-start' }}>
                          <input
                            type="radio"
                            name="shipping_method"
                            checked={selected}
                            disabled={quoting}
                            onChange={() => void handleSelectShippingMethod(opt.method_id)}
                            style={{ marginTop: 4 }}
                          />
                          <div>
                            <strong style={{ display: 'block', fontSize: 14 }}>{opt.method_name}</strong>
                            <span style={{ fontSize: 12, color: 'var(--sf-text-secondary)' }}>
                              {opt.carrier_code ? `${opt.carrier_code} · ` : ''}
                              {opt.zone_name}
                              {opt.estimated_days_min && opt.estimated_days_max
                                ? ` · Est. ${opt.estimated_days_min}–${opt.estimated_days_max} business days`
                                : ''}
                            </span>
                          </div>
                        </div>
                        <strong className="sf-tabular" style={{ fontSize: 14 }}>
                          {opt.free_threshold_applied || opt.effective_amount.amount_minor === 0
                            ? 'Free'
                            : formatMoney(opt.effective_amount, config.defaultLocale)}
                        </strong>
                      </label>
                    );
                  })}
                </div>
              )}
            </section>
          ) : null}

          {/* Step 3: Payment Provider & Confirm */}
          {quote ? (
            <section className="sf-card" aria-labelledby="chk-payment-heading" data-testid="checkout-payment-section">
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 14 }}>
                <Lock size={18} aria-hidden="true" />
                <h2 id="chk-payment-heading" style={{ fontSize: 18 }}>
                  {requiresShipping ? '3.' : '2.'} Payment Method
                </h2>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: 10, marginBottom: 16 }} role="radiogroup" aria-label="Payment method">
                <label
                  className={`sf-radio-card ${paymentProvider === 'stripe_v1' ? 'sf-radio-card-selected' : ''}`}
                  data-testid="payment-option-stripe"
                >
                  <div style={{ display: 'flex', gap: 10, alignItems: 'flex-start' }}>
                    <input
                      type="radio"
                      name="payment_provider"
                      checked={paymentProvider === 'stripe_v1'}
                      onChange={() => setPaymentProvider('stripe_v1')}
                      style={{ marginTop: 4 }}
                    />
                    <div>
                      <strong style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 14 }}>
                        <CreditCard size={15} aria-hidden="true" />
                        Card Payment (Stripe
                        {paymentConfig?.stripe_mode === 'test' ? ' — Test Mode' : ''})
                      </strong>
                      <span style={{ fontSize: 12, color: 'var(--sf-text-secondary)' }}>
                        Tokenized directly inside Stripe Payment Element. Raw card numbers and CVV are never collected or stored by FERQORA.
                      </span>
                    </div>
                  </div>
                </label>

                <label
                  className={`sf-radio-card ${paymentProvider === 'manual_v1' ? 'sf-radio-card-selected' : ''}`}
                  data-testid="payment-option-manual"
                >
                  <div style={{ display: 'flex', gap: 10, alignItems: 'flex-start' }}>
                    <input
                      type="radio"
                      name="payment_provider"
                      checked={paymentProvider === 'manual_v1'}
                      onChange={() => setPaymentProvider('manual_v1')}
                      style={{ marginTop: 4 }}
                    />
                    <div>
                      <strong style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 14 }}>
                        <Landmark size={15} aria-hidden="true" />
                        Manual Bank Transfer / Invoice
                      </strong>
                      <span style={{ fontSize: 12, color: 'var(--sf-text-secondary)' }}>
                        Places order in pending payment state until merchant verifies payment receipt.
                      </span>
                    </div>
                  </div>
                </label>
              </div>

              <div className="sf-alert sf-alert-info" style={{ marginBottom: 16, fontSize: 13 }}>
                <ShieldCheck size={16} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
                <span>
                  Quote fingerprint <code className="sf-mono">{quote.quote_fingerprint.slice(0, 14)}…</code> locks
                  your authoritative server total of{' '}
                  <strong className="sf-tabular">{formatMoney(quote.grand_total, config.defaultLocale)}</strong>.
                </span>
              </div>

              {pendingStripeSession ? (
                <StripePaymentForm
                  publishableKey={pendingStripeSession.publishableKey}
                  clientSecret={pendingStripeSession.clientSecret}
                  amountLabel={formatMoney(pendingStripeSession.quote.grand_total, config.defaultLocale)}
                  returnUrl={
                    typeof window !== 'undefined'
                      ? `${window.location.origin}/order-confirmation`
                      : '/order-confirmation'
                  }
                  quoteExpiresAt={pendingStripeSession.quote.expires_at}
                  stripeMode={paymentConfig?.stripe_mode}
                  onSubmitted={() => {
                    const session = pendingStripeSession;
                    setPendingStripeSession(null);
                    // Never mark paid client-side; persist only sanitized receipt (strip client_secret!)
                    completeOrderAndResetCart({
                      confirmation: {
                        ...session.confirmation,
                        provider_client_secret: null,
                      },
                      quote: session.quote,
                      customerEmail: email.trim(),
                      paymentProvider: 'stripe_v1',
                      confirmedAt: new Date().toISOString(),
                    });
                    navigate('/order-confirmation', { replace: true });
                  }}
                  onCancel={() => {
                    setPendingStripeSession(null);
                    setError(
                      'Card payment was not submitted. Your order remains pending payment; you may check its status or choose another method.'
                    );
                  }}
                />
              ) : (
                <button
                  type="button"
                  className="sf-btn sf-btn-primary sf-btn-full"
                  disabled={confirming || quoting}
                  onClick={() => void handleConfirmOrder()}
                  data-testid="confirm-order-btn"
                >
                  <Lock size={15} aria-hidden="true" />
                  {confirming
                    ? 'Confirming order...'
                    : `Place Order · ${formatMoney(quote.grand_total, config.defaultLocale)}`}
                </button>
              )}
            </section>
          ) : null}
        </div>

        {/* Right Column: Live Order Summary */}
        <aside className="sf-card" aria-label="Checkout summary" style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <h2 style={{ fontSize: 19 }}>Order Summary</h2>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {cart.lines.map((line) => (
              <div
                key={line.id}
                style={{ display: 'flex', justifyContent: 'space-between', gap: 12, fontSize: 14 }}
              >
                <div>
                  <strong style={{ display: 'block' }}>{line.title}</strong>
                  <span style={{ fontSize: 12, color: 'var(--sf-text-secondary)' }}>
                    Qty {line.quantity} · {line.sku}
                  </span>
                </div>
                <span className="sf-tabular" style={{ fontWeight: 600 }}>
                  {formatMoney(line.line_subtotal, config.defaultLocale)}
                </span>
              </div>
            ))}
          </div>

          <div style={{ borderTop: '1px solid var(--sf-border-subtle)', paddingTop: 14 }}>
            <PromotionCodeInput
              appliedCode={cart.coupon_code}
              disabled={cartMutating || quoting || confirming}
              onApply={applyCoupon}
              onRemove={removeCoupon}
            />
          </div>

          <div style={{ borderTop: '1px solid var(--sf-border-subtle)', paddingTop: 12 }} data-testid="checkout-totals">
            <div className="sf-summary-row">
              <span>Subtotal</span>
              <span className="sf-tabular" data-testid="quote-subtotal">
                {formatMoney(quote ? quote.subtotal : cart.subtotal, config.defaultLocale)}
              </span>
            </div>

            {(quote ? quote.discount_total.amount_minor : cart.discount_total.amount_minor) > 0 ? (
              <div className="sf-summary-row" style={{ color: 'var(--sf-success-text)' }}>
                <span>Discounts</span>
                <span className="sf-tabular" data-testid="quote-discount">
                  -{formatMoney(quote ? quote.discount_total : cart.discount_total, config.defaultLocale)}
                </span>
              </div>
            ) : null}

            <div className="sf-summary-row">
              <span>Shipping</span>
              <span className="sf-tabular" data-testid="quote-shipping">
                {quote
                  ? quote.shipping_total.amount_minor === 0
                    ? 'Free'
                    : formatMoney(quote.shipping_total, config.defaultLocale)
                  : requiresShipping
                    ? 'Enter address'
                    : 'Free (Digital)'}
              </span>
            </div>

            <div className="sf-summary-row">
              <span>
                {quote
                  ? quote.tax_inclusive
                    ? 'Authoritative tax (included in price)'
                    : 'Authoritative tax'
                  : 'Estimated tax (pending address quote)'}
              </span>
              <span className="sf-tabular" data-testid="quote-tax">
                {quote ? formatMoney(quote.tax_total, config.defaultLocale) : 'Calculated on quote'}
              </span>
            </div>
            {quote?.tax_calculation_ref ? (
              <div className="sf-summary-row" data-testid="quote-tax-ref" style={{ fontSize: 12, color: 'var(--sf-text-secondary)' }}>
                <span>Tax calculation ref</span>
                <code className="sf-mono">{quote.tax_calculation_ref}</code>
              </div>
            ) : null}

            <div className="sf-summary-row sf-summary-total">
              <span>Total</span>
              <span className="sf-tabular" data-testid="quote-grand-total">
                {quote
                  ? formatMoney(quote.grand_total, config.defaultLocale)
                  : formatMoney(
                      {
                        amount_minor: Math.max(0, cart.subtotal.amount_minor - cart.discount_total.amount_minor),
                        currency: cart.currency,
                      },
                      config.defaultLocale
                    )}
              </span>
            </div>
            <div className="sf-summary-row" data-testid="checkout-transaction-currency">
              <span>Transaction currency</span>
              <span className="sf-tabular">{quote ? quote.currency : cart.currency}</span>
            </div>
            {(() => {
              const payableTotal = quote
                ? quote.grand_total
                : {
                    amount_minor: Math.max(
                      0,
                      cart.subtotal.amount_minor - cart.discount_total.amount_minor
                    ),
                    currency: cart.currency,
                  };
              const indicativeEstimate = formatIndicativeEstimate(payableTotal);
              if (!displayConversionEnabled || displayCurrency === baseCurrency || !indicativeEstimate) {
                return null;
              }
              return (
                <div
                  className="sf-alert sf-alert-info"
                  data-testid="checkout-fx-indicative-disclosure"
                  style={{ marginTop: 10, fontSize: 12 }}
                >
                  <div>
                    <strong>Indicative Display Estimate ({displayCurrency}):</strong> ≈{' '}
                    <span className="sf-tabular">
                      {formatMoney(indicativeEstimate.converted, locale)}
                    </span>
                    <div style={{ marginTop: 4, color: 'var(--sf-text-secondary)' }}>
                      Rate: {indicativeEstimate.rateDirectionLabel} • Provenance:{' '}
                      {indicativeEstimate.provenanceTag} • Quoted: {indicativeEstimate.rateTimestamp}
                      . You will be charged in{' '}
                      <strong>{payableTotal.currency} (Transaction Currency)</strong>.
                    </div>
                  </div>
                </div>
              );
            })()}
          </div>
        </aside>
      </div>
    </div>
  );
}
