import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ACTIVE_COMMERCE_CURRENCY_COUNT,
  ACTIVE_COMMERCE_CURRENCY_LIST,
  CURRENCY_DATASET_LIST_ONE_PUBLISHED,
  CURRENCY_DATASET_VERSION,
  FerqoraApiError,
  FerqoraClient,
  MonetaryValidationError,
  addMoney,
  assertValidMoney,
  formatMinorUnitsDecimal,
  formatMoneyLocalized,
  getCurrencyMinorUnits,
  isActiveCommerceCurrency,
  isIso4217ListOne,
  lookupIso4217Currency,
  parseDecimalToMinorUnits,
  subtractMoney,
  validateCurrencyCode,
} from '../dist/index.js';

test('FerqoraClient enforces Idempotency-Key length on confirmCheckout', async () => {
  const client = new FerqoraClient({
    baseUrl: 'https://api.ferqora.app/api/v1',
    publishableKey: 'pk_live_store_1',
    fetchImpl: async () => new Response('{}', { status: 202 }),
  });

  await assert.rejects(
    async () => {
      await client.confirmCheckout('550e8400-e29b-41d4-a716-446655440000', 'short', {
        quote_fingerprint: 'a'.repeat(64),
        payment_provider: 'stripe_v1',
      });
    },
    /Idempotency-Key must be between 8 and 255 characters/
  );
});

test('FerqoraClient sends headers and parses CheckoutConfirmResponse', async () => {
  let capturedHeaders = {};
  let capturedUrl = '';

  const client = new FerqoraClient({
    baseUrl: 'https://api.ferqora.app/api/v1/',
    publishableKey: 'pk_storefront_001',
    fetchImpl: async (url, init) => {
      capturedUrl = String(url);
      capturedHeaders = init?.headers ?? {};
      return new Response(
        JSON.stringify({
          checkout_id: '550e8400-e29b-41d4-a716-446655440000',
          order_id: '660e8400-e29b-41d4-a716-446655440001',
          order_number: 'FQ-10001',
          status: 'payment_pending',
          payment_intent_id: '770e8400-e29b-41d4-a716-446655440002',
        }),
        { status: 202, headers: { 'Content-Type': 'application/json' } }
      );
    },
  });

  const resp = await client.confirmCheckout(
    '550e8400-e29b-41d4-a716-446655440000',
    'idem-key-12345678',
    {
      quote_fingerprint: 'f'.repeat(64),
      payment_provider: 'stripe_v1',
    }
  );

  assert.equal(
    capturedUrl,
    'https://api.ferqora.app/api/v1/storefront/checkouts/550e8400-e29b-41d4-a716-446655440000/confirm'
  );
  assert.equal(capturedHeaders['X-Ferqora-Publishable-Key'], 'pk_storefront_001');
  assert.equal(capturedHeaders['Idempotency-Key'], 'idem-key-12345678');
  assert.equal(resp.order_number, 'FQ-10001');
  assert.equal(resp.status, 'payment_pending');
});

test('FerqoraClient maps structured 409 error to FerqoraApiError', async () => {
  const client = new FerqoraClient({
    baseUrl: 'https://api.ferqora.app/api/v1',
    bearerToken: 'adm_tok_123',
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          code: 'REFUND_EXCEEDS_CAPTURED_AMOUNT',
          message: 'Cumulative refund exceeds captured amount',
          request_id: '880e8400-e29b-41d4-a716-446655440099',
        }),
        { status: 409, headers: { 'Content-Type': 'application/json' } }
      ),
  });

  await assert.rejects(
    async () => {
      await client.adminCreateRefund(
        '660e8400-e29b-41d4-a716-446655440001',
        'idem-refund-0001',
        'totp-step-up-ok',
        {
          payment_intent_id: '770e8400-e29b-41d4-a716-446655440002',
          amount: { amount_minor: 50000, currency: 'USD' },
          reason: 'Customer return',
        }
      );
    },
    (err) => {
      assert.ok(err instanceof FerqoraApiError);
      assert.equal(err.status, 409);
      assert.equal(err.error.code, 'REFUND_EXCEEDS_CAPTURED_AMOUNT');
      return true;
    }
  );
});

test('FerqoraClient propagates X-Ferqora-Cart-Token and confirms manual payment', async () => {
  let cartHeader = '';
  let manualUrl = '';
  const client = new FerqoraClient({
    baseUrl: 'https://api.ferqora.app/api/v1',
    publishableKey: 'pk_live_1',
    cartToken: 'ctok_guest_secret_123',
    bearerToken: 'adm_owner_1',
    fetchImpl: async (url, init) => {
      const u = String(url);
      if (u.includes('/carts/')) {
        cartHeader = init?.headers?.['X-Ferqora-Cart-Token'] ?? '';
        return new Response(JSON.stringify({ id: 'cart-1', lines: [] }), { status: 200 });
      }
      manualUrl = u;
      return new Response(
        JSON.stringify({
          order_id: 'ord-1',
          payment_intent_id: 'pi-1',
          order_status: 'confirmed',
          payment_status: 'paid',
          evidence_reference: 'WIRE-2026-01',
          verified_by_staff_id: 'staff-1',
        }),
        { status: 200 }
      );
    },
  });

  await client.addCartLine('cart-1', 'var-1', 2);
  assert.equal(cartHeader, 'ctok_guest_secret_123');

  const manualResp = await client.adminConfirmManualPayment(
    'ord-1',
    'idem-manual-0001',
    'true',
    { evidence_reference: 'WIRE-2026-01' }
  );
  assert.equal(manualUrl, 'https://api.ferqora.app/api/v1/admin/orders/ord-1/payments/manual-confirm');
  assert.equal(manualResp.payment_status, 'paid');
});

test('FerqoraClient supports Phase 3 pricing and promotions endpoints', async () => {
  const calls = [];
  const client = new FerqoraClient({
    baseUrl: 'https://api.ferqora.app/api/v1',
    publishableKey: 'pk_live_1',
    cartToken: 'ctok_guest_1',
    bearerToken: 'adm_owner_1',
    fetchImpl: async (url, init) => {
      calls.push({ url: String(url), method: init?.method });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    },
  });

  await client.applyCoupon('cart-1', 'WELCOME10');
  await client.removeCoupon('cart-1');
  await client.adminCreatePriceList('idem-pl-00001', { code: 'vip', name: 'VIP', priority: 10 });
  await client.adminPreviewPricing({ variant_id: '550e8400-e29b-41d4-a716-446655440000', currency: 'USD', quantity: 5 });
  await client.adminCreatePromotion('idem-promo-01', { code: 'WELCOME10', name: 'Welcome 10%', discount_type: 'percentage_bps', discount_value: 1000 });
  await client.adminUpdatePromotion('660e8400-e29b-41d4-a716-446655440001', { status: 'paused' });
  await client.quoteShippingOptions({ cart_id: '550e8400-e29b-41d4-a716-446655440000' });
  await client.adminListShippingZones();
  await client.adminCreateShippingZone('idem-sz-0001', { name: 'West Coast', country_codes: ['US'], region_codes: ['CA'] });
  await client.adminCreateShippingMethod('idem-sm-0001', { zone_id: '550e8400-e29b-41d4-a716-446655440000', code: 'ca-exp', name: 'CA Express' });
  await client.adminCreateShippingRate('idem-sr-0001', { method_id: '550e8400-e29b-41d4-a716-446655440000', currency: 'USD', amount_minor: 900 });

  assert.equal(calls.length, 11);
  assert.equal(calls[0].url, 'https://api.ferqora.app/api/v1/storefront/carts/cart-1/coupons');
  assert.equal(calls[0].method, 'POST');
  assert.equal(calls[1].method, 'DELETE');
  assert.equal(calls[2].url, 'https://api.ferqora.app/api/v1/admin/price-lists');
  assert.equal(calls[3].url, 'https://api.ferqora.app/api/v1/admin/pricing/preview');
  assert.equal(calls[4].url, 'https://api.ferqora.app/api/v1/admin/promotions');
  assert.equal(calls[5].method, 'PATCH');
  assert.equal(calls[6].url, 'https://api.ferqora.app/api/v1/storefront/shipping/quotes');
  assert.equal(calls[7].url, 'https://api.ferqora.app/api/v1/admin/shipping/zones');
  assert.equal(calls[8].url, 'https://api.ferqora.app/api/v1/admin/shipping/zones');
  assert.equal(calls[9].url, 'https://api.ferqora.app/api/v1/admin/shipping/methods');
  assert.equal(calls[10].url, 'https://api.ferqora.app/api/v1/admin/shipping/rates');
});

test('FerqoraClient supports Phase 3-05 Tax Engine endpoints', async () => {
  const calls = [];
  const client = new FerqoraClient({
    baseUrl: 'https://api.ferqora.app/api/v1',
    publishableKey: 'pk_live_1',
    cartToken: 'ctok_guest_1',
    bearerToken: 'adm_owner_1',
    fetchImpl: async (url, init) => {
      calls.push({ url: String(url), method: init?.method });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    },
  });

  await client.adminListTaxZones();
  await client.adminCreateTaxZone({ name: 'US Standard', country_code: 'US', authority_level: 'country', jurisdiction_code: 'US', tax_regime: 'sales_tax', priority: 10, active: true }, 'idem-tz-0001');
  await client.adminUpdateTaxZone('zone-uuid-1', { priority: 20, expected_version: 1 });
  await client.adminListTaxRules();
  await client.adminCreateTaxRule({ tax_zone_id: 'zone-uuid-1', name: 'US 10%', tax_class: 'standard', rate_bps: 1000, tax_target: 'merchandise', priority: 10, calculation_order: 0, compound: false, active: true }, 'idem-tr-0001');
  await client.adminUpdateTaxRule('rule-uuid-1', { rate_bps: 1200, expected_version: 1 });
  await client.adminCreateTaxExemption({ exemption_category: 'non_profit', country_code: 'US', certificate_reference: 'NPO-001' }, 'idem-ex-0001');
  await client.adminPreviewTax({ currency: 'USD', destination_country: 'US', lines: [{ line_key: 'L1', tax_class: 'standard', amount_minor: 10000 }] });

  assert.equal(calls.length, 8);
  assert.equal(calls[0].url, 'https://api.ferqora.app/api/v1/admin/tax/zones');
  assert.equal(calls[0].method, 'GET');
  assert.equal(calls[1].url, 'https://api.ferqora.app/api/v1/admin/tax/zones');
  assert.equal(calls[1].method, 'POST');
  assert.equal(calls[2].url, 'https://api.ferqora.app/api/v1/admin/tax/zones/zone-uuid-1');
  assert.equal(calls[2].method, 'PATCH');
  assert.equal(calls[3].url, 'https://api.ferqora.app/api/v1/admin/tax/rules');
  assert.equal(calls[3].method, 'GET');
  assert.equal(calls[4].url, 'https://api.ferqora.app/api/v1/admin/tax/rules');
  assert.equal(calls[4].method, 'POST');
  assert.equal(calls[5].url, 'https://api.ferqora.app/api/v1/admin/tax/rules/rule-uuid-1');
  assert.equal(calls[5].method, 'PATCH');
  assert.equal(calls[6].url, 'https://api.ferqora.app/api/v1/admin/tax/exemptions');
  assert.equal(calls[6].method, 'POST');
  assert.equal(calls[7].url, 'https://api.ferqora.app/api/v1/admin/tax/preview');
  assert.equal(calls[7].method, 'POST');
});

test('FerqoraClient supports Phase 3-06 Inventory, Fulfillment, Returns & Cycle Count endpoints', async () => {
  const calls = [];
  const client = new FerqoraClient({
    baseUrl: 'https://api.ferqora.app/api/v1',
    publishableKey: 'pk_live_1',
    cartToken: 'ctok_guest_1',
    bearerToken: 'adm_owner_1',
    fetchImpl: async (url, init) => {
      calls.push({ url: String(url), method: init?.method });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    },
  });

  await client.adminListInventoryLocations();
  await client.adminCreateInventoryLocation({ code: 'wh-east', name: 'East WH', country_code: 'US' }, 'idem-loc-0001');
  await client.adminUpdateInventoryLocation('loc-1', { priority: 5, expected_version: 1 });
  await client.adminListStockLevels();
  await client.adminListStockMovements();
  await client.adminListFulfillments();
  await client.adminCreateFulfillmentOrder({ order_id: 'ord-1', location_id: 'loc-1', lines: [] }, 'idem-ful-0001');
  await client.adminUpdateFulfillmentOrder('ful-1', { status: 'picking', expected_version: 1 });
  await client.adminCreateShipment('ful-1', { carrier: 'UPS', tracking_number: '1Z999' }, 'idem-shp-0001');
  await client.adminListReturns();
  await client.adminCreateReturnRequest({ order_id: 'ord-1', reason: 'Damaged', lines: [] }, 'idem-ret-0001');
  await client.adminUpdateReturn('ret-1', { status: 'approved', expected_version: 1 });
  await client.adminInspectReturnLine('ret-1', { return_line_id: 'rl-1', item_condition: 'unopened', disposition: 'restock' });
  await client.adminRequestReturnRefund('ret-1', {}, 'idem-rref-0001');
  await client.adminListCycleCounts();
  await client.adminCreateCycleCount({ location_id: 'loc-1', variant_ids: [] }, 'idem-cc-0001');
  await client.adminSubmitCycleCount('cc-1', { expected_version: 1, lines: [] });
  await client.adminApproveCycleCount('cc-1', { expected_version: 2 });

  assert.equal(calls.length, 18);
  assert.equal(calls[0].url, 'https://api.ferqora.app/api/v1/admin/inventory/locations');
  assert.equal(calls[8].url, 'https://api.ferqora.app/api/v1/admin/fulfillments/ful-1/shipments');
  assert.equal(calls[12].url, 'https://api.ferqora.app/api/v1/returns/ret-1/inspect'.replace('/v1/returns', '/v1/admin/returns'));
  assert.equal(calls[17].url, 'https://api.ferqora.app/api/v1/admin/inventory/cycle-counts/cc-1/approve');
});

test('FerqoraClient covers all P3-08 Storefront, Admin & Integration contract methods including 204 responses', async () => {
  const calls = [];
  const client = new FerqoraClient({
    baseUrl: 'https://api.ferqora.app/api/v1',
    publishableKey: 'pk_live_1',
    cartToken: 'ctok_guest_1',
    bearerToken: 'tok_scoped_or_staff',
    fetchImpl: async (url, init) => {
      const u = String(url);
      calls.push({ url: u, method: init?.method, headers: init?.headers ?? {} });
      if (u.endsWith('/attributes') || u.endsWith('/categories')) {
        return new Response(null, { status: 204 });
      }
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    },
  });

  await client.listCategories({ limit: 15 });
  await client.getCart('cart-1');
  await client.getCheckout('chk-1');
  await client.lookupGuestOrder('FQ-10001', 'glt_' + 'a'.repeat(64));
  await client.adminGetStore();
  await client.adminUpdateStore('true', { name: 'Updated Store', tax_inclusive_pricing: true });
  await client.adminListProducts({ limit: 10, status: 'active' });
  await client.adminCreateProduct('idem-prod-0001', { title: 'Tee', handle: 'tee', variants: [] });
  await client.adminGetProduct('prod-1');
  await client.adminUpdateProduct('prod-1', { expected_version: 1, title: 'Tee v2' });
  await client.adminAddProductMedia('prod-1', {
    storage_key: 'k1',
    public_url: 'https://cdn.ferqora.app/k1.webp',
    mime_type: 'image/webp',
    byte_size: 1024,
    alt_text: 'Front',
    sha256_hex: 'a'.repeat(64),
  });
  const attrRes = await client.adminSetProductAttributes('prod-1', { attributes: [] });
  assert.equal(attrRes, undefined);
  const catRes = await client.adminAssociateProductCategories('prod-1', { category_ids: [] });
  assert.equal(catRes, undefined);
  await client.adminListInventoryBalances({ limit: 25 });
  await client.adminAdjustInventory('idem-adj-00001', {
    variant_id: 'var-1',
    quantity_delta: 5,
    reason: 'Cycle adjustment',
  });
  await client.adminListReconciliationExceptions({ order_id: 'ord-1', limit: 10 });
  await client.adminListOrders({ limit: 20 });
  await client.adminCancelOrder('ord-1', 'idem-can-00001', 'Customer requested cancel');
  await client.adminCreateOrderReturn('ord-1', 'idem-oret-0001', { reason: 'Damaged', lines: [] });
  await client.adminGetFulfillmentOrder('ful-1');
  await client.adminUpdateShipment('ful-1', 'shp-1', { status: 'delivered', expected_version: 1 });
  await client.adminGetReturn('ret-1');
  await client.adminReconcileRefundOutcome('ref-1', 'idem-rec-00001', { succeeded: true, provider_refund_ref: 're_123' });
  await client.adminListPriceLists({ limit: 10 });
  await client.adminListPricesForList('pl-1');
  await client.adminListPromotions({ limit: 10 });
  await client.adminAnonymizeCustomer('cust-1', 'idem-anon-0001');
  await client.adminListAuditEvents({ limit: 50 });
  await client.integrationListOrders({ limit: 30 });
  await client.integrationCreateFulfillment('ord-1', 'idem-iful-0001', {
    location_id: 'loc-1',
    carrier: 'UPS',
    tracking_number: '1Z999',
    lines: [{ order_line_id: 'ol-1', quantity: 1 }],
  });
  await client.integrationSyncInventoryBalance('idem-isync-001', {
    sku: 'SKU-1',
    location_code: 'default-wh',
    on_hand: 42,
    reason: 'ERP nightly sync',
  });

  assert.equal(calls.length, 31);
  assert.equal(calls[0].url, 'https://api.ferqora.app/api/v1/storefront/categories?limit=15');
  assert.equal(calls[3].url, 'https://api.ferqora.app/api/v1/storefront/orders/lookup?order_number=FQ-10001');
  assert.ok(!calls[3].url.includes('token='));
  assert.ok(calls[3].headers['X-Ferqora-Guest-Order-Token']?.startsWith('glt_'));
  assert.equal(calls[5].method, 'PATCH');
  assert.equal(calls[5].headers['X-Step-Up-Verified'], 'true');
  assert.equal(calls[10].url, 'https://api.ferqora.app/api/v1/admin/products/prod-1/media');
  assert.equal(calls[11].method, 'PUT');
  assert.equal(calls[12].url, 'https://api.ferqora.app/api/v1/admin/products/prod-1/categories');
  assert.equal(calls[28].url, 'https://api.ferqora.app/api/v1/integrations/orders?limit=30');
  assert.equal(calls[29].url, 'https://api.ferqora.app/api/v1/integrations/orders/ord-1/fulfillments');
  assert.equal(calls[30].method, 'PUT');
  assert.equal(calls[30].url, 'https://api.ferqora.app/api/v1/integrations/inventory/balances');
});

test('TypeScript source packages/sdk-ts/src/index.ts executes identically under Node 24 native TS stripping', async () => {
  const tsMod = await import('../src/index.ts');
  const client = new tsMod.FerqoraClient({
    baseUrl: 'https://api.ferqora.app/api/v1',
    bearerToken: 'int_key_1',
    fetchImpl: async () => new Response(JSON.stringify({ items: [] }), { status: 200 }),
  });
  const res = await client.listCategories({ limit: 5 });
  assert.deepEqual(res, { items: [] });
});

test('FerqoraClient supports Phase 4-01 Staff Authentication & TOTP MFA endpoints', async () => {
  const calls = [];
  const client = new FerqoraClient({
    baseUrl: 'https://api.ferqora.app/api/v1',
    fetchImpl: async (url, init) => {
      calls.push({ url: String(url), method: init?.method, headers: init?.headers ?? {} });
      return new Response(
        JSON.stringify({
          session_id: '550e8400-e29b-41d4-a716-446655440000',
          challenge_id: '550e8400-e29b-41d4-a716-446655440000',
          mfa_challenge_token: 'mfa_chall_example',
          mfa_required: true,
          expires_at: '2026-01-01T00:05:00Z',
          store_id: '550e8400-e29b-41d4-a716-446655440001',
          access_token: null,
        }),
        { status: 200 }
      );
    },
  });

  const loginRes = await client.adminLogin({
    email: 'owner@ferqora.app',
    password: 'StrongPassword!2026',
  });
  assert.equal(loginRes.mfa_required, true);
  assert.equal(loginRes.access_token, null);

  await client.adminVerifyMfa({ totp_code: '123456' }, loginRes.mfa_challenge_token);

  assert.equal(calls.length, 2);
  assert.equal(calls[0].url, 'https://api.ferqora.app/api/v1/admin/auth/login');
  assert.equal(calls[0].method, 'POST');
  assert.equal(calls[1].url, 'https://api.ferqora.app/api/v1/admin/auth/mfa/verify');
  assert.equal(calls[1].method, 'POST');
  assert.equal(calls[1].headers['Authorization'], 'Bearer mfa_chall_example');
});

test('FerqoraClient supports Phase 4-02 Theme, Extension Apps & Outbound Webhook Subscription endpoints', async () => {
  const calls = [];
  const client = new FerqoraClient({
    baseUrl: 'https://api.ferqora.app/api/v1',
    publishableKey: 'pk_live_1',
    bearerToken: 'tok_admin_or_app',
    fetchImpl: async (url, init) => {
      calls.push({ url: String(url), method: init?.method, headers: init?.headers ?? {} });
      return new Response(JSON.stringify({ ok: true, items: [] }), { status: 200 });
    },
  });

  await client.storefrontGetActiveTheme({ locale: 'en-US' });
  await client.adminListInstalledApps({ limit: 25 });
  await client.adminInstallApp('idem-app-0001', 'true', {
    app_identifier: 'acme.erp-sync',
    name: 'Acme ERP Sync',
    version: '1.0.0',
    sdk_constraint: '^1.0.0',
    permissions: ['orders.read', 'webhooks.read', 'webhooks.write'],
    supported_events: ['order.placed.v1'],
  });
  await client.integrationListWebhookSubscriptions({ limit: 20 });
  await client.integrationCreateWebhookSubscription('idem-wh-0001', {
    event_type: 'order.placed.v1',
    target_url: 'https://hooks.acme-erp.example/ferqora',
  });

  assert.equal(calls.length, 5);
  assert.equal(calls[0].url, 'https://api.ferqora.app/api/v1/storefront/theme?locale=en-US');
  assert.equal(calls[1].url, 'https://api.ferqora.app/api/v1/admin/apps?limit=25');
  assert.equal(calls[2].url, 'https://api.ferqora.app/api/v1/admin/apps');
  assert.equal(calls[2].headers['X-Step-Up-Verified'], 'true');
  assert.equal(calls[2].headers['Idempotency-Key'], 'idem-app-0001');
  assert.equal(calls[3].url, 'https://api.ferqora.app/api/v1/integrations/webhooks/subscriptions?limit=20');
  assert.equal(calls[4].url, 'https://api.ferqora.app/api/v1/integrations/webhooks/subscriptions');
  assert.equal(calls[4].headers['Idempotency-Key'], 'idem-wh-0001');
});

test('FerqoraClient supports all 17 Phase 4-03 Merchant Admin Dashboard endpoints', async () => {
  const calls = [];
  const client = new FerqoraClient({
    baseUrl: 'https://api.ferqora.app/api/v1',
    bearerToken: 'sess_admin_p403',
    fetchImpl: async (url, init) => {
      calls.push({ url: String(url), method: init?.method, headers: init?.headers ?? {} });
      if (String(url).endsWith('/admin/auth/logout')) {
        return new Response(null, { status: 204 });
      }
      return new Response(JSON.stringify({ ok: true, items: [] }), { status: 200 });
    },
  });

  await client.adminGetMe();
  await client.adminGetAnalyticsOverview({ range: '30d' });
  await client.adminListCategories({ limit: 50 });
  await client.adminCreateCategory({ handle: 'outerwear', name: 'Outerwear' });
  await client.adminListCustomers({ limit: 25, search: 'alice' });
  await client.adminGetCustomer('cust-1');
  await client.adminListThemes({ limit: 20 });
  await client.adminUpsertThemeDraft({
    theme_id: 'ferqora.default-editorial',
    name: 'Editorial',
    theme_version: '1.0.0',
    compatibility_version: '^1.0.0',
    locale: 'en-US',
    config: {
      tokens: {},
      sections: {},
      layout: {},
      navigation: {},
      components: {},
      assets: [],
      responsive: {},
    },
  });
  await client.adminPublishTheme('theme-1');
  await client.adminUnpublishTheme('theme-1');
  await client.adminUpdateAppStatus('app-1', 'disabled', 'true');
  await client.adminListWebhookSubscriptions({ limit: 20 });
  await client.adminCreateWebhookSubscription('idem-admin-wh-1', {
    installed_app_id: 'app-1',
    event_type: 'order.placed.v1',
    target_url: 'https://hooks.example.com/events',
  });
  await client.adminRotateWebhookSecret('sub-1', 'true', 24);
  await client.adminListWebhookDeliveries({ status: 'dead_lettered', limit: 20 });
  await client.adminRedriveWebhookDelivery('deliv-1');
  await client.adminLogout();

  assert.equal(calls.length, 17);
  assert.equal(calls[0].url, 'https://api.ferqora.app/api/v1/admin/auth/me');
  assert.equal(calls[1].url, 'https://api.ferqora.app/api/v1/admin/analytics/overview?range=30d');
  assert.equal(calls[4].url, 'https://api.ferqora.app/api/v1/admin/customers?limit=25&search=alice');
  assert.equal(calls[10].method, 'PATCH');
  assert.equal(calls[10].headers['X-Step-Up-Verified'], 'true');
  assert.equal(calls[13].headers['X-Step-Up-Verified'], 'true');
  assert.equal(calls[16].url, 'https://api.ferqora.app/api/v1/admin/auth/logout');
});

test('FerqoraClient covers P4-04 storefront discovery, optimistic cart, ETag theme cache, header guest lookup & sitemap', async () => {
  const calls = [];
  const client = new FerqoraClient({
    baseUrl: 'https://api.ferqora.app/api/v1',
    publishableKey: 'pk_live_storefront',
    fetchImpl: async (url, init) => {
      const u = String(url);
      calls.push({
        url: u,
        method: init?.method ?? 'GET',
        headers: init?.headers ?? {},
        body: init?.body ? JSON.parse(String(init.body)) : undefined,
      });
      if (u.includes('/storefront/theme') && init?.headers?.['If-None-Match'] === '"etag-v1"') {
        return new Response(null, { status: 304, headers: { ETag: '"etag-v1"' } });
      }
      if (u.includes('/storefront/theme')) {
        return new Response(JSON.stringify({ theme_id: 'default', etag: 'etag-v1' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json', ETag: '"etag-v1"' },
        });
      }
      if (u.includes('/storefront/sitemap.xml')) {
        return new Response('<urlset><url><loc>/</loc></url></urlset>', {
          status: 200,
          headers: { 'Content-Type': 'application/xml' },
        });
      }
      return new Response(JSON.stringify({ items: [], next_cursor: null }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    },
  });

  await client.listProducts({ category: 'apparel', sort: 'price_asc', q: 'hoodie', limit: 12, cursor: '12' });
  await client.addCartLine('cart-1', 'var-1', 2, 'ctok_1', 3);
  await client.updateCartLine('cart-1', 'line-1', 4, 'ctok_1', 4);
  const t1 = await client.storefrontGetActiveThemeWithCache({ locale: 'en-US' });
  const t2 = await client.storefrontGetActiveThemeWithCache({ locale: 'en-US', ifNoneMatch: '"etag-v1"' });
  await client.lookupGuestOrder('FQ-999', 'glt_secret_token_never_in_url_000001');
  const sitemap = await client.storefrontGetSitemapXml();

  assert.equal(t1.notModified, false);
  assert.equal(t1.etag, '"etag-v1"');
  assert.equal(t2.notModified, true);
  assert.ok(sitemap.includes('<urlset>'));
  assert.ok(calls[0].url.includes('category=apparel'));
  assert.ok(calls[0].url.includes('sort=price_asc'));
  assert.equal(calls[1].body.expected_version, 3);
  assert.equal(calls[2].body.expected_version, 4);
  assert.ok(!calls[5].url.includes('glt_secret_token'));
  assert.equal(calls[5].headers['X-Ferqora-Guest-Order-Token'], 'glt_secret_token_never_in_url_000001');
});

test('P5-12A SDK exposes complete authoritative ISO 4217 registry and canonical validation', () => {
  assert.equal(ACTIVE_COMMERCE_CURRENCY_COUNT, 155);
  assert.equal(ACTIVE_COMMERCE_CURRENCY_LIST.length, 155);
  assert.equal(CURRENCY_DATASET_LIST_ONE_PUBLISHED, '2026-09-17');
  assert.ok(CURRENCY_DATASET_VERSION.startsWith('2026-09-17'));

  // Zero-, two-, and three-decimal metadata
  assert.equal(getCurrencyMinorUnits('JPY'), 0);
  assert.equal(getCurrencyMinorUnits('VND'), 0);
  assert.equal(getCurrencyMinorUnits('CLP'), 0);
  assert.equal(getCurrencyMinorUnits('KRW'), 0);
  assert.equal(getCurrencyMinorUnits('USD'), 2);
  assert.equal(getCurrencyMinorUnits('CAD'), 2);
  assert.equal(getCurrencyMinorUnits('XCG'), 2);
  assert.equal(getCurrencyMinorUnits('KWD'), 3);
  assert.equal(getCurrencyMinorUnits('BHD'), 3);
  assert.equal(getCurrencyMinorUnits('OMR'), 3);
  assert.equal(getCurrencyMinorUnits('TND'), 3);

  // Distinction between ISO 4217 List One validity vs active commerce support
  assert.equal(isIso4217ListOne('XAU'), true);
  assert.equal(isIso4217ListOne('CLF'), true);
  assert.equal(isActiveCommerceCurrency('XAU'), false);
  assert.equal(isActiveCommerceCurrency('CLF'), false);
  assert.equal(lookupIso4217Currency('BGN')?.status, 'withdrawn');
  assert.equal(lookupIso4217Currency('ANG')?.status, 'withdrawn');

  // Strict canonical uppercase, non-commerce, withdrawn, malformed, unknown rejection
  for (const [bad, expectedCode] of [
    ['usd', 'NON_CANONICAL_CURRENCY_CODE'],
    ['Usd', 'NON_CANONICAL_CURRENCY_CODE'],
    ['US', 'INVALID_CURRENCY_CODE'],
    [' USD ', 'INVALID_CURRENCY_CODE'],
    ['XAU', 'NON_COMMERCE_CURRENCY'],
    ['XTS', 'NON_COMMERCE_CURRENCY'],
    ['XXX', 'NON_COMMERCE_CURRENCY'],
    ['CLF', 'NON_COMMERCE_CURRENCY'],
    ['BGN', 'WITHDRAWN_CURRENCY'],
    ['ANG', 'WITHDRAWN_CURRENCY'],
    ['ZZZ', 'UNSUPPORTED_CURRENCY'],
  ]) {
    assert.throws(
      () => validateCurrencyCode(bad),
      (err) => err instanceof MonetaryValidationError && err.code === expectedCode
    );
  }
});

test('P5-12A SDK enforces exact zero-float parsing, arithmetic, localization & client guards', async () => {
  assert.equal(parseDecimalToMinorUnits('19.99', 'USD'), 1999);
  assert.equal(parseDecimalToMinorUnits('250000', 'VND'), 250000);
  assert.equal(parseDecimalToMinorUnits('1.250', 'BHD'), 1250);
  assert.equal(formatMinorUnitsDecimal(1999, 'USD'), '19.99');
  assert.equal(formatMinorUnitsDecimal(250000, 'VND'), '250000');
  assert.equal(formatMinorUnitsDecimal(1250, 'BHD'), '1.250');

  // Rejects unsupported precision (never silently truncates)
  for (const [raw, ccy] of [
    ['10.5', 'JPY'],
    ['100.0', 'CLP'],
    ['10.123', 'USD'],
    ['1.2345', 'KWD'],
  ]) {
    assert.throws(
      () => parseDecimalToMinorUnits(raw, ccy),
      (err) => err instanceof MonetaryValidationError && err.code === 'INVALID_MONETARY_PRECISION'
    );
  }

  // Exact arithmetic & currency mismatch / underflow
  assert.deepEqual(
    addMoney({ amount_minor: 1500, currency: 'CAD' }, { amount_minor: 499, currency: 'CAD' }),
    { amount_minor: 1999, currency: 'CAD' }
  );
  assert.deepEqual(
    subtractMoney({ amount_minor: 1500, currency: 'CAD' }, { amount_minor: 500, currency: 'CAD' }),
    { amount_minor: 1000, currency: 'CAD' }
  );
  assert.throws(
    () => addMoney({ amount_minor: 100, currency: 'USD' }, { amount_minor: 100, currency: 'EUR' }),
    (err) => err instanceof MonetaryValidationError && err.code === 'CURRENCY_MISMATCH'
  );
  assert.throws(
    () => subtractMoney({ amount_minor: 100, currency: 'USD' }, { amount_minor: 200, currency: 'USD' }),
    (err) => err instanceof MonetaryValidationError && err.code === 'ARITHMETIC_OVERFLOW'
  );
  assert.throws(
    () => assertValidMoney({ amount_minor: 10.5, currency: 'USD' }),
    (err) => err instanceof MonetaryValidationError && err.code === 'INVALID_MONETARY_AMOUNT'
  );

  // Locale-aware formatting without changing currency
  assert.equal(
    formatMoneyLocalized({ amount_minor: 123450, currency: 'EUR' }, { locale: 'de-DE', showCurrencyCode: true }),
    '€1.234,50 EUR'
  );
  assert.equal(
    formatMoneyLocalized({ amount_minor: 1250, currency: 'BHD' }, { locale: 'en-US', showCurrencyCode: true }),
    'BHD 1.250'
  );

  // FerqoraClient rejects non-canonical or non-commerce currencies BEFORE sending any HTTP call
  let fetchCalled = false;
  const client = new FerqoraClient({
    baseUrl: 'https://api.ferqora.app/api/v1',
    publishableKey: 'pk_live_1',
    bearerToken: 'adm_tok_1',
    fetchImpl: async () => {
      fetchCalled = true;
      return new Response('{}', { status: 200 });
    },
  });

  await assert.rejects(
    async () => client.createCart('usd'),
    (err) => err instanceof MonetaryValidationError && err.code === 'NON_CANONICAL_CURRENCY_CODE'
  );
  await assert.rejects(
    async () => client.createCart('XAU'),
    (err) => err instanceof MonetaryValidationError && err.code === 'NON_COMMERCE_CURRENCY'
  );
  await assert.rejects(
    async () => client.adminUpdateStore('step-up', { default_currency: 'BGN' }),
    (err) => err instanceof MonetaryValidationError && err.code === 'WITHDRAWN_CURRENCY'
  );
  assert.equal(fetchCalled, false);
});

test('P5-12B ISO 3166 geography registry, canonical validation, and market-access SDK contracts', async () => {
  const sdk = await import('../dist/index.js');
  assert.equal(sdk.ISO3166_COUNTRIES.length, 249);
  assert.equal(sdk.OFFICIALLY_ASSIGNED_COUNTRY_COUNT, 249);
  assert.equal(sdk.lookupCountry('US')?.alpha3, 'USA');
  assert.equal(sdk.lookupCountry('US')?.numeric, '840');
  assert.equal(sdk.lookupCountry('HK')?.entity_type, 'special_administrative_region');
  assert.equal(sdk.lookupCountry('HK')?.postal_code_requirement, 'not_used');
  assert.equal(sdk.lookupCountry('PR')?.entity_type, 'dependent_territory');
  assert.equal(sdk.getCountryDisplayName('VN', 'vi'), 'Việt Nam');
  assert.equal(sdk.getCountryDisplayName('VN', 'en'), 'Vietnam');

  assert.throws(
    () => sdk.assertValidCountryCode('AN'),
    (err) => err instanceof sdk.GeographyValidationError && err.code === 'WITHDRAWN_COUNTRY_CODE'
  );
  assert.throws(
    () => sdk.assertValidCountryCode('XK'),
    (err) => err instanceof sdk.GeographyValidationError && err.code === 'NON_ISO_TERRITORY_CODE'
  );
  assert.throws(
    () => sdk.assertValidCountryCode('us'),
    (err) => err instanceof sdk.GeographyValidationError && err.code === 'INVALID_COUNTRY_CODE'
  );

  const calls = [];
  const client = new sdk.FerqoraClient({
    baseUrl: 'https://api.ferqora.app/api/v1',
    publishableKey: 'pk_pub_1',
    bearerToken: 'adm_tok_1',
    fetchImpl: async (url, init) => {
      calls.push({ url: String(url), method: init?.method, headers: init?.headers ?? {} });
      return new Response(JSON.stringify({ ok: true, items: [] }), { status: 200 });
    },
  });

  await client.listGeographyCountries({ locale: 'vi', include_historical: true });
  await client.listGeographySubdivisions('VN', { locale: 'vi' });
  await client.validateStorefrontAddress({
    recipient_name: 'Mei Ling',
    line1: '18 Connaught Rd',
    city: 'Hong Kong',
    country_code: 'HK',
  });
  await client.updateCartDestination('cart-1', { country_code: 'VN', subdivision_code: 'VN-SG' }, 'ctok_1');
  await client.evaluateStorefrontMarketAccess({ country_code: 'US', subdivision_code: 'US-CA' });
  await client.adminListPlatformCountryReadiness({ state: 'pending_review' });
  await client.adminGetMerchantMarketPolicy();
  await client.adminUpsertMerchantMarketPolicy(
    { default_policy: 'allow_listed_only', allowed_countries: ['US', 'VN'], blocked_countries: ['KP'] },
    'step-up-token'
  );
  await client.adminListProductMarketRestrictions();
  await client.adminUpsertProductMarketRestriction({
    product_id: '550e8400-e29b-41d4-a716-446655440000',
    product_kind: 'digital',
    blocked_countries: ['DE'],
  });
  await client.adminEvaluateMarketAccess({ country_code: 'US', subdivision_code: 'US-NY' });
  await client.adminListMarketAccessAudits({ limit: 25 });

  assert.equal(calls.length, 12);
  assert.equal(calls[0].url, 'https://api.ferqora.app/api/v1/geography/countries?locale=vi&include_historical=true');
  assert.equal(calls[1].url, 'https://api.ferqora.app/api/v1/geography/countries/VN/subdivisions?locale=vi');
  assert.equal(calls[2].url, 'https://api.ferqora.app/api/v1/storefront/addresses/validate');
  assert.equal(calls[3].method, 'PATCH');
  assert.equal(calls[3].url, 'https://api.ferqora.app/api/v1/storefront/carts/cart-1/destination');
  assert.equal(calls[4].url, 'https://api.ferqora.app/api/v1/storefront/market-access/evaluate');
  assert.equal(calls[5].url, 'https://api.ferqora.app/api/v1/admin/markets/platform-readiness?state=pending_review');
  assert.equal(calls[7].method, 'PUT');
  assert.equal(calls[7].headers['X-Step-Up-Verified'], 'step-up-token');
  assert.equal(calls[10].url, 'https://api.ferqora.app/api/v1/admin/markets/evaluate');
  assert.equal(calls[11].url, 'https://api.ferqora.app/api/v1/admin/markets/audits?limit=25');

  // P5-12B-R1 CLDR 49 provenance parity assertions
  assert.equal(sdk.GEOGRAPHY_ISO_3166_1_PARITY, 'NOT_VERIFIED');
  assert.equal(sdk.GEOGRAPHY_ISO_3166_2_OFFICIAL_PARITY, 'NOT_VERIFIED');
  const hkMeta = sdk.ISO3166_COUNTRIES.find((c) => c.alpha2 === 'HK');
  assert.equal(hkMeta?.source_code, 'HK');
  assert.equal(hkMeta?.code_provenance, 'cldr_49_iso3166_1_derived');
});

test('P5-12C Global Tax & Payment Provider Architecture SDK contract methods', async () => {
  const calls = [];
  const client = new FerqoraClient({
    baseUrl: 'https://api.ferqora.app/api/v1',
    bearerToken: 'adm_tok',
    publishableKey: 'pk_test_123',
    fetchImpl: async (url, init = {}) => {
      calls.push({ url: String(url), method: init.method ?? 'GET', headers: init.headers ?? {} });
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    },
  });

  await client.adminListTaxProviders();
  await client.adminUpsertTaxProvider(
    'ferqora_local_v1',
    { display_name: 'Local Engine', lifecycle_state: 'test_only' },
    'step-up-1'
  );
  await client.adminListTaxJurisdictions();
  await client.adminUpsertTaxJurisdiction(
    'US',
    { status: 'test_only', tax_regime: 'sales_tax', tax_inclusive: false },
    'step-up-2'
  );
  await client.adminListTaxAudits({ limit: 20 });
  await client.quoteStorefrontTax({
    currency: 'USD',
    destination_country: 'US',
    lines: [{ line_key: 'l1', amount_minor: 5000, quantity: 1 }],
  });
  await client.adminListPaymentProviders();
  await client.adminUpsertPaymentProvider(
    'stripe_v1',
    {
      lifecycle_state: 'test_only',
      account_country_code: 'US',
      settlement_currency: 'USD',
      enabled_payment_methods: ['card'],
      allowed_countries: ['US'],
    },
    'step-up-3'
  );
  await client.getStorefrontPaymentCapabilities({ country: 'US', currency: 'USD' });

  assert.equal(calls.length, 9);
  assert.equal(calls[0].url, 'https://api.ferqora.app/api/v1/admin/tax/providers');
  assert.equal(calls[1].url, 'https://api.ferqora.app/api/v1/admin/tax/providers/ferqora_local_v1');
  assert.equal(calls[1].headers['X-Step-Up-Verified'], 'step-up-1');
  assert.equal(calls[2].url, 'https://api.ferqora.app/api/v1/admin/tax/jurisdictions');
  assert.equal(calls[3].url, 'https://api.ferqora.app/api/v1/admin/tax/jurisdictions/US');
  assert.equal(calls[4].url, 'https://api.ferqora.app/api/v1/admin/tax/audits?limit=20');
  assert.equal(calls[5].url, 'https://api.ferqora.app/api/v1/storefront/tax/quote');
  assert.equal(calls[6].url, 'https://api.ferqora.app/api/v1/admin/payments/providers');
  assert.equal(calls[7].url, 'https://api.ferqora.app/api/v1/admin/payments/providers/stripe_v1');
  assert.equal(calls[8].url, 'https://api.ferqora.app/api/v1/storefront/payments/capabilities?country=US&currency=USD');
});

test('FerqoraClient supports P5-12D Global Privacy & Data Governance endpoints', async () => {
  const calls = [];
  const client = new FerqoraClient({
    baseUrl: 'https://api.ferqora.app/api/v1',
    bearerToken: 'adm_tok_privacy',
    fetchImpl: async (url, init = {}) => {
      calls.push({ url: String(url), method: init.method ?? 'GET', headers: init.headers ?? {} });
      return new Response(JSON.stringify({ ok: true, items: [] }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    },
  });

  await client.adminGetPrivacyInventory();
  await client.adminListPrivacyDsars({ limit: 25 });
  await client.adminCreatePrivacyDsar(
    { request_type: 'export', subject_email: 'alice@example.com' },
    'step-up-p1'
  );
  await client.adminVerifyPrivacyDsar('dsar-1', { challenge_token: 'tok-1' }, 'step-up-p2');
  await client.adminGeneratePrivacyExport('dsar-1', { format: 'json' }, 'step-up-p3');
  await client.adminErasePrivacyDsar('dsar-1', 'step-up-p4');
  await client.adminReapplyPrivacyTombstones('step-up-p5');
  await client.adminListPrivacyRetentionPolicies();
  await client.adminListPrivacyLegalHolds();
  await client.adminCreatePrivacyLegalHold(
    { scope_type: 'store', reason_code: 'DISPUTE', authority_reference: 'CASE-1' },
    'step-up-p6'
  );
  await client.adminListPrivacyRegions();
  await client.adminUpsertPrivacyRegion(
    'EU-CENTRAL',
    {
      data_location: 'eu-central-1',
      processing_location: 'eu-central-1',
      transfer_status: 'pending_review',
    },
    'step-up-p7'
  );
  await client.adminListPrivacyAudits({ limit: 10 });
  await client.storefrontCreatePrivacyDsar({ request_type: 'access', email: 'alice@example.com' });
  await client.storefrontGetPrivacyDsar('dsar-1', 'alice@example.com');
  await client.storefrontGetPrivacyPreferences('cust-1', 'alice@example.com');
  await client.storefrontUpdatePrivacyPreferences('cust-1', 'alice@example.com', {
    consent_type: 'marketing_email',
    granted: false,
    communication_class: 'optional_marketing',
  });

  assert.equal(calls.length, 17);
  assert.equal(calls[0].url, 'https://api.ferqora.app/api/v1/admin/privacy/inventory');
  assert.equal(calls[2].headers['X-Step-Up-Verified'], 'step-up-p1');
  assert.equal(calls[11].url, 'https://api.ferqora.app/api/v1/admin/privacy/regions/EU-CENTRAL');
  assert.equal(calls[14].headers['X-Ferqora-Customer-Email'], 'alice@example.com');
  assert.equal(calls[16].method, 'PUT');
});

test('FerqoraClient supports P5-12E Global Merchant Experience & Localization endpoints', async () => {
  const calls = [];
  const client = new FerqoraClient({
    baseUrl: 'https://api.ferqora.app/api/v1',
    bearerToken: 'adm_tok_i18n',
    fetchImpl: async (url, init = {}) => {
      calls.push({ url: String(url), method: init.method ?? 'GET', headers: init.headers ?? {} });
      return new Response(JSON.stringify({ ok: true, items: [] }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    },
  });

  await client.adminGetLocalizationSettings();
  await client.adminUpsertLocalizationSettings(
    {
      default_locale: 'en-US',
      fallback_locale: 'en-US',
      enabled_locales: ['en-US', 'vi-VN', 'ja-JP', 'ar-SA'],
      show_language_switcher: true,
      default_timezone: 'Asia/Ho_Chi_Minh',
    },
    'step-up-loc-1'
  );
  await client.adminListCatalogTranslations({ entity_type: 'product', locale: 'vi-VN' });
  await client.adminUpsertCatalogTranslation(
    {
      entity_type: 'product',
      entity_id: 'prod-1',
      locale_code: 'vi-VN',
      title: 'Áo thun',
      slug: 'ao-thun',
      status: 'draft',
    },
    'step-up-loc-2'
  );
  await client.adminApproveCatalogTranslation('tr-1', 'step-up-loc-3');
  await client.adminPublishCatalogTranslation('tr-1', 'step-up-loc-4');
  await client.adminExportCatalogTranslations({ locale: 'vi-VN' });
  await client.adminImportCatalogTranslations({ items: [] }, 'step-up-loc-5');
  await client.adminUpsertVariantCustomsMetadata(
    'var-1',
    {
      country_of_origin: 'VN',
      customs_description: 'Cotton T-shirt',
      hs_tariff_code: '6109.10',
      declared_value_minor: 2500,
      declared_value_currency: 'USD',
    },
    'step-up-loc-6'
  );
  await client.storefrontGetLocalization({ locale: 'ar-SA' });
  await client.listProducts({ locale: 'ja-JP', limit: 10 });
  await client.getProductByHandle('ao-thun', { locale: 'vi-VN' });

  assert.equal(calls.length, 12);
  assert.equal(calls[0].url, 'https://api.ferqora.app/api/v1/admin/localization/settings');
  assert.equal(calls[1].headers['X-Step-Up-Verified'], 'step-up-loc-1');
  assert.equal(calls[2].url, 'https://api.ferqora.app/api/v1/admin/localization/translations?entity_type=product&locale=vi-VN');
  assert.equal(calls[4].url, 'https://api.ferqora.app/api/v1/admin/localization/translations/tr-1/approve');
  assert.equal(calls[5].url, 'https://api.ferqora.app/api/v1/admin/localization/translations/tr-1/publish');
  assert.equal(calls[8].url, 'https://api.ferqora.app/api/v1/admin/products/variants/var-1/customs');
  assert.equal(calls[9].url, 'https://api.ferqora.app/api/v1/storefront/localization?locale=ar-SA');
  assert.equal(calls[10].url, 'https://api.ferqora.app/api/v1/storefront/products?limit=10&locale=ja-JP');
  assert.equal(calls[11].url, 'https://api.ferqora.app/api/v1/storefront/products/ao-thun?locale=vi-VN');
});

test('FerqoraClient supports P5-12F Global FX & Currency Conversion Engine endpoints and zero-float BigInt FX math', async () => {
  const tsMod = await import('../src/index.ts');
  // 1. Exact BigInt conversion across 2-decimal, 0-decimal, and 3-decimal currencies
  const eur = tsMod.convertMoneyWithExactRate({ amount_minor: 10000, currency: 'USD' }, 'EUR', '0.925');
  assert.deepEqual(eur, { amount_minor: 9250, currency: 'EUR' });
  const jpy = tsMod.convertMoneyWithExactRate({ amount_minor: 1050, currency: 'USD' }, 'JPY', '149.85');
  assert.deepEqual(jpy, { amount_minor: 1573, currency: 'JPY' });
  const kwd = tsMod.convertMoneyWithExactRate({ amount_minor: 10000, currency: 'USD' }, 'KWD', '0.3075');
  assert.deepEqual(kwd, { amount_minor: 30750, currency: 'KWD' });

  // 2. All 13 P5-12F HTTP client methods
  const calls = [];
  const client = new FerqoraClient({
    baseUrl: 'https://api.ferqora.app/api/v1',
    bearerToken: 'adm_tok_fx',
    fetchImpl: async (url, init = {}) => {
      calls.push({ url: String(url), method: init.method ?? 'GET', headers: init.headers ?? {} });
      return new Response(JSON.stringify({ ok: true, items: [] }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    },
  });

  await client.adminListFxProviders();
  await client.adminUpsertFxProvider(
    'ferqora_synthetic_test_fx_v1',
    {
      display_name: 'Synthetic FX',
      rate_type: 'executable_rate',
      lifecycle_state: 'test_only',
      is_synthetic_test_only: true,
    },
    'step-fx-1'
  );
  await client.adminGetFxPolicy();
  await client.adminUpsertFxPolicy(
    {
      base_currency: 'USD',
      allowed_display_currencies: ['USD', 'EUR', 'JPY'],
      allowed_transaction_currencies: ['USD', 'EUR'],
      display_conversion_enabled: true,
      transaction_conversion_enabled: true,
      spread_bps: 0,
      proportional_fee_bps: 0,
    },
    'step-fx-2'
  );
  await client.adminListFxRates();
  await client.adminRecordFxRate(
    {
      provider_code: 'ferqora_synthetic_test_fx_v1',
      base_currency: 'USD',
      quote_currency: 'EUR',
      rate_decimal_str: '0.925',
      rate_type: 'executable_rate',
      source_version: 'v1',
      provenance_tag: 'TEST_ONLY',
      is_synthetic_test_only: true,
    },
    'step-fx-3'
  );
  await client.adminRecordFxSettlement(
    {
      order_id: 'ord-1',
      presentment_currency: 'EUR',
      presentment_amount_minor: 9250,
      settlement_currency: 'USD',
      settlement_amount_minor: 10000,
      provider_reported_rate_str: '1.08108108',
      provider_code: 'stripe_v1',
      provider_settlement_ref: 'ba_123',
      evidence_source: 'synthetic_test_fixture',
    },
    'step-fx-4'
  );
  await client.adminListFxAudits({ limit: 20 });
  await client.storefrontGetFxCapabilities();
  await client.storefrontPreviewDisplayFxConversion({
    source_currency: 'USD',
    source_amount_minor: 10000,
    target_currency: 'EUR',
  });
  await client.storefrontCreateFxQuote({
    base_currency: 'USD',
    quote_currency: 'EUR',
    source_amount_minor: 10000,
  });
  await client.storefrontGetFxQuote('fxq-1');
  await client.storefrontAcceptFxQuote('fxq-1');

  assert.equal(calls.length, 13);
  assert.equal(calls[0].url, 'https://api.ferqora.app/api/v1/admin/fx/providers');
  assert.equal(calls[1].headers['X-Step-Up-Verified'], 'step-fx-1');
  assert.equal(calls[3].url, 'https://api.ferqora.app/api/v1/admin/fx/policy');
  assert.equal(calls[5].url, 'https://api.ferqora.app/api/v1/admin/fx/rates');
  assert.equal(calls[6].url, 'https://api.ferqora.app/api/v1/admin/fx/settlements');
  assert.equal(calls[8].url, 'https://api.ferqora.app/api/v1/storefront/fx/capabilities');
  assert.equal(calls[9].url, 'https://api.ferqora.app/api/v1/storefront/fx/display-preview');
  assert.equal(calls[12].url, 'https://api.ferqora.app/api/v1/storefront/fx/quotes/fxq-1/accept');
});


test('P5-12G-03 FerqoraClient covers all 6 strictly read-only Global Market Readiness endpoints, query encoding, and error mapping', async () => {
  const calls = [];
  const client = new FerqoraClient({
    baseUrl: 'https://api.ferqora.app/api/v1',
    bearerToken: 'sess_platform_owner_p512g03',
    fetchImpl: async (url, init = {}) => {
      const u = String(url);
      calls.push({ url: u, method: init.method ?? 'GET', headers: init.headers ?? {} });
      if (u.includes('scope=store_market') && u.includes('store_id=00000000-0000-0000-0000-000000000002')) {
        return new Response(
          JSON.stringify({
            code: 'CROSS_TENANT_ACCESS_DENIED',
            message: 'Access denied for requested store scope',
            request_id: '11111111-1111-4111-8111-111111111111',
          }),
          { status: 403, headers: { 'content-type': 'application/json' } }
        );
      }
      return new Response(
        JSON.stringify({
          contract_version: 'p5-12g-03.v1',
          evaluated_at: '2026-11-28T12:00:00Z',
          read_only_projection: true,
          items: [],
          pagination: {
            page: 1,
            limit: 20,
            total_items: 0,
            total_pages: 0,
            has_next_page: false,
            has_prev_page: false,
          },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      );
    },
  });

  await client.adminGetReadinessOverview({ release_action: 'github_release' });
  await client.adminGetReadinessCountry('US', {
    scope: 'platform_country',
    subdivision: 'US-CA',
  });
  await client.adminListReadinessMatrix({
    scope: 'platform_country',
    country_code: 'DE',
    status: 'PENDING_REVIEW',
    domain_id: 'domain_04_tax_invoicing',
    page: 2,
    limit: 10,
  });
  await client.adminListReadinessEvidence({
    scope: 'platform_country',
    domain_id: 'domain_02_country_sanctions',
    country_code: 'SG',
    status: 'verified',
    evidence_kind: 'country_promotion_gate',
    classification: 'expired',
    page: 1,
    limit: 25,
  });
  await client.adminListReadinessApprovals({
    decision_id: 'A4',
    auth_id: 'AUTH-01',
    status: 'not_authorized',
    page: 1,
    limit: 20,
  });
  await client.adminListReadinessAudits({
    event_kind: 'approval_projected',
    scope: 'platform_release_governance',
    from: '2026-11-01T00:00:00Z',
    to: '2026-11-28T23:59:59Z',
    page: 1,
    limit: 15,
  });

  assert.equal(calls.length, 6);
  for (const call of calls) {
    assert.equal(call.method, 'GET');
    assert.equal(call.headers['Authorization'], 'Bearer sess_platform_owner_p512g03');
  }
  assert.equal(
    calls[0].url,
    'https://api.ferqora.app/api/v1/admin/readiness/overview?release_action=github_release'
  );
  assert.equal(
    calls[1].url,
    'https://api.ferqora.app/api/v1/admin/readiness/countries/US?scope=platform_country&subdivision=US-CA'
  );
  assert.equal(
    calls[2].url,
    'https://api.ferqora.app/api/v1/admin/readiness/matrix?scope=platform_country&country_code=DE&status=PENDING_REVIEW&domain_id=domain_04_tax_invoicing&page=2&limit=10'
  );
  assert.equal(
    calls[3].url,
    'https://api.ferqora.app/api/v1/admin/readiness/evidence?scope=platform_country&domain_id=domain_02_country_sanctions&country_code=SG&status=verified&evidence_kind=country_promotion_gate&classification=expired&page=1&limit=25'
  );
  assert.equal(
    calls[4].url,
    'https://api.ferqora.app/api/v1/admin/readiness/approvals?decision_id=A4&auth_id=AUTH-01&status=not_authorized&page=1&limit=20'
  );
  assert.equal(
    calls[5].url,
    'https://api.ferqora.app/api/v1/admin/readiness/audits?event_kind=approval_projected&scope=platform_release_governance&from=2026-11-01T00%3A00%3A00Z&to=2026-11-28T23%3A59%3A59Z&page=1&limit=15'
  );

  // Client-side canonical ISO country code validation before network call
  assert.throws(() => client.adminGetReadinessCountry('zz'), /ISO 3166-1/i);
  assert.throws(() => client.adminListReadinessMatrix({ country_code: 'ZZ' }), /ISO 3166-1/i);

  // Error mapping on 403 cross-tenant denial
  await assert.rejects(
    () =>
      client.adminListReadinessEvidence({
        scope: 'store_market',
        store_id: '00000000-0000-0000-0000-000000000002',
      }),
    (err) => {
      assert.ok(err instanceof FerqoraApiError);
      assert.equal(err.status, 403);
      assert.equal(err.error.code, 'CROSS_TENANT_ACCESS_DENIED');
      return true;
    }
  );
});


test('P5-12G-04 adminGetMe exposes authoritative boolean is_platform_admin flag', async () => {
  const client = new FerqoraClient({
    baseUrl: 'https://api.ferqora.app/api/v1',
    bearerToken: 'sess_platform_owner_p512g04',
    fetchImpl: async () =>
      new Response(
        JSON.stringify({
          session_id: '11111111-1111-4111-8111-111111111111',
          user_id: '22222222-2222-4222-8222-222222222222',
          email: 'owner@ferqora.app',
          full_name: 'Platform Owner',
          store_id: '33333333-3333-4333-8333-333333333333',
          store_slug: 'main-store',
          store_name: 'Main Store',
          store_currency: 'USD',
          role_slug: 'owner',
          permissions: ['audit.read', 'store.manage', 'store.read'],
          mfa_verified: true,
          is_platform_admin: true,
          step_up_verified_until: null,
          expires_at: '2026-12-01T00:00:00Z',
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      ),
  });

  const me = await client.adminGetMe();
  assert.equal(me.is_platform_admin, true);
  assert.equal(me.mfa_verified, true);
  assert.ok(me.permissions.includes('audit.read'));
  assert.ok(me.permissions.includes('store.manage'));
});

test('M1.2 FerqoraClient transactional email settings, step-up MFA, and delivery queue', async () => {
  const calls = [];
  const client = new FerqoraClient({
    baseUrl: 'https://api.ferqora.app/api/v1',
    bearerToken: 'adm_owner_email_1',
    fetchImpl: async (url, init) => {
      calls.push({ url: String(url), method: init?.method, headers: init?.headers });
      return new Response(JSON.stringify({ ok: true, items: [] }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    },
  });

  await client.adminGetEmailNotificationConfig();
  await client.adminUpsertEmailNotificationConfig('true', {
    provider_kind: 'smtp',
    enabled: true,
    from_name: 'Flagship Store',
    from_email: 'orders@flagship.example',
    smtp_host: 'smtp.flagship.example',
    smtp_port: 587,
    smtp_tls_mode: 'starttls',
    smtp_username: 'mailer',
    credential: 'super-secret-smtp-password',
  });
  await client.adminSendTestEmailNotification('idem-email-test-0001', 'true', {
    recipient_email: 'owner@flagship.example',
    locale: 'vi-VN',
  });
  await client.adminListEmailDeliveries({ limit: 25 });

  assert.equal(calls.length, 4);
  assert.equal(calls[0].url, 'https://api.ferqora.app/api/v1/admin/settings/notifications/email');
  assert.equal(calls[0].method, 'GET');
  assert.equal(calls[1].method, 'PUT');
  assert.equal(calls[1].headers['X-Step-Up-Verified'], 'true');
  assert.equal(calls[2].url, 'https://api.ferqora.app/api/v1/admin/settings/notifications/email/test');
  assert.equal(calls[2].method, 'POST');
  assert.equal(calls[2].headers['Idempotency-Key'], 'idem-email-test-0001');
  assert.equal(calls[3].url, 'https://api.ferqora.app/api/v1/admin/notifications/email/deliveries?limit=25');
});

test('M1.3 FerqoraClient guided merchant onboarding endpoints', async () => {
  const calls = [];
  const client = new FerqoraClient({
    baseUrl: 'https://api.ferqora.app/api/v1',
    bearerToken: 'adm_owner_onboard_1',
    fetchImpl: async (url, init) => {
      calls.push({ url: String(url), method: init?.method, body: init?.body });
      return new Response(
        JSON.stringify({
          store_id: 'st-1',
          completed_steps: 2,
          total_steps: 6,
          percent_complete: 33,
          is_complete: false,
          steps: [],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      );
    },
  });

  const status = await client.adminGetOnboardingStatus();
  assert.equal(status.total_steps, 6);
  await client.adminUpdateOnboardingState({ acknowledge_step: 'payments_configured' });

  assert.equal(calls[0].url, 'https://api.ferqora.app/api/v1/admin/onboarding');
  assert.equal(calls[0].method, 'GET');
  assert.equal(calls[1].url, 'https://api.ferqora.app/api/v1/admin/onboarding');
  assert.equal(calls[1].method, 'PUT');
});

test('Wave 2 FerqoraClient covers theme editor, routing, gift cards, bulk jobs, analytics & adapters', async () => {
  const calls = [];
  const client = new FerqoraClient({
    baseUrl: 'https://api.ferqora.app/api/v1',
    bearerToken: 'adm_wave2',
    publishableKey: 'pk_wave2',
    fetchImpl: async (url, init = {}) => {
      calls.push({ url: String(url), method: init.method ?? 'GET', headers: init.headers ?? {} });
      return new Response(JSON.stringify({ items: [], ok: true }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    },
  });

  await client.adminSaveThemeLayoutDraft('home', [{ type: 'hero', heading: 'Summer' }]);
  await client.adminPublishThemeLayout('home');
  await client.getStorefrontThemeLayout('home');
  await client.adminUpsertRoutingPolicy({
    strategy: 'fewest_splits',
    allow_split_shipments: true,
    max_splits_per_order: 3,
    prefer_single_location_when_possible: true,
  });
  await client.adminIssueGiftCard({ initial_amount_minor: 5000, currency: 'USD' });
  await client.adminCreateBulkJob({ job_kind: 'catalog_export', format: 'csv' });
  await client.adminRefreshAnalytics();
  await client.adminGetCohortAnalytics();
  await client.adminUpsertAdapterConfig('true', 'vnpay', { enabled: true, secret: 'sec-1234' });

  assert.equal(calls.length, 9);
  assert.equal(calls[0].url, 'https://api.ferqora.app/api/v1/admin/themes/layouts/home');
  assert.equal(calls[2].url, 'https://api.ferqora.app/api/v1/storefront/themes/layouts/home');
  assert.equal(calls[2].headers['X-Ferqora-Publishable-Key'], 'pk_wave2');
  assert.equal(calls[8].headers['X-Step-Up-Verified'], 'true');
});

test('Wave 3 FerqoraClient covers B2B, bundles, WASM hooks, POS, GraphQL v2, SSO/SCIM, e-invoicing & SIEM', async () => {
  const calls = [];
  const client = new FerqoraClient({
    baseUrl: 'https://api.ferqora.app/api/v1',
    bearerToken: 'adm_wave3',
    publishableKey: 'pk_wave3',
    fetchImpl: async (url, init = {}) => {
      calls.push({ url: String(url), method: init.method ?? 'GET', headers: init.headers ?? {} });
      if (String(url).endsWith('/audit-export')) {
        return new Response('{"action":"test"}\n', { status: 200 });
      }
      return new Response(JSON.stringify({ items: [], data: {}, ok: true }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    },
  });

  await client.adminListB2bOrganizations();
  await client.adminCreateB2bOrganization({ slug: 'acme', name: 'Acme', payment_terms: 'net_30', credit_limit_minor: 100000, currency: 'USD' });
  await client.adminListBundles();
  await client.adminUpsertBundle({ parent_product_id: 'p1', parent_variant_id: 'v1', bundle_kind: 'fixed_bundle', pricing_mode: 'fixed_bundle_price', components: [] });
  await client.adminCreatePosRegister({ location_id: 'l1', code: 'pos-1', name: 'Front Desk' });
  await client.adminUpsertSsoProvider('true', { provider_kind: 'oidc', slug: 'okta', issuer_url: 'https://okta.example.com', client_id: 'cid', enabled: true });
  await client.adminIssueEInvoice({ order_id: 'o1', standard: 'vn_decree_70', seller_tax_id: '0101234567' });
  const ndjson = await client.adminExportSiemAuditNdjson();
  await client.queryStorefrontGraphqlV2('{ store { slug } }');

  assert.equal(calls.length, 9);
  assert.equal(ndjson.trim(), '{"action":"test"}');
  assert.equal(calls[8].url, 'https://api.ferqora.app/api/v2/storefront/graphql');
  assert.equal(calls[8].headers['X-Ferqora-Publishable-Key'], 'pk_wave3');
});
