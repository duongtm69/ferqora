-- =============================================================================
-- FERQORA PRODUCTION MIGRATION ROLLBACK: 0001_initial_schema.down.sql
-- Target: PostgreSQL 16+
-- Drops all triggers, functions, and tables in strict reverse dependency order
-- =============================================================================

BEGIN;

DROP TRIGGER IF EXISTS trg_return_lines_cap ON return_lines;
DROP FUNCTION IF EXISTS fn_enforce_return_quantity_cap();

DROP TRIGGER IF EXISTS trg_fulfillment_lines_cap ON fulfillment_lines;
DROP FUNCTION IF EXISTS fn_enforce_fulfillment_quantity_cap();

DROP TRIGGER IF EXISTS trg_payment_refunds_ceiling ON payment_refunds;
DROP FUNCTION IF EXISTS fn_enforce_refund_ceiling();

DROP TRIGGER IF EXISTS trg_order_lines_immutable ON order_lines;
DROP FUNCTION IF EXISTS fn_prevent_order_line_mutation();

DROP TRIGGER IF EXISTS trg_order_status_events_immutable ON order_status_events;
DROP TRIGGER IF EXISTS trg_inventory_movements_immutable ON inventory_movements;
DROP TRIGGER IF EXISTS trg_payment_transactions_immutable ON payment_transactions;
DROP TRIGGER IF EXISTS trg_audit_events_immutable ON audit_events;
DROP FUNCTION IF EXISTS fn_prevent_immutable_table_mutation();

-- 14. Extensions, Outbox & Operations
DROP TABLE IF EXISTS audit_events CASCADE;
DROP TABLE IF EXISTS jobs CASCADE;
DROP TABLE IF EXISTS idempotency_keys CASCADE;
DROP TABLE IF EXISTS webhook_delivery_attempts CASCADE;
DROP TABLE IF EXISTS outbox_events CASCADE;
DROP TABLE IF EXISTS webhook_subscriptions CASCADE;
DROP TABLE IF EXISTS app_grants CASCADE;
DROP TABLE IF EXISTS installed_apps CASCADE;

-- 13. Content, SEO & Themes
DROP TABLE IF EXISTS theme_settings CASCADE;
DROP TABLE IF EXISTS theme_instances CASCADE;
DROP TABLE IF EXISTS redirects CASCADE;
DROP TABLE IF EXISTS menus CASCADE;
DROP TABLE IF EXISTS pages CASCADE;

-- 12. Fulfillments, Shipments & Returns
DROP TABLE IF EXISTS return_lines CASCADE;
DROP TABLE IF EXISTS returns CASCADE;
DROP TABLE IF EXISTS shipments CASCADE;
DROP TABLE IF EXISTS fulfillment_lines CASCADE;
DROP TABLE IF EXISTS fulfillments CASCADE;

-- 11. Payments, Webhooks & Refund Ledger
DROP TABLE IF EXISTS provider_webhook_events CASCADE;
DROP TABLE IF EXISTS payment_refunds CASCADE;
DROP TABLE IF EXISTS payment_transactions CASCADE;
DROP TABLE IF EXISTS payment_attempts CASCADE;
DROP TABLE IF EXISTS payment_intents CASCADE;

-- 10. Orders & Immutable Snapshots
DROP TABLE IF EXISTS coupon_redemptions CASCADE;
DROP TABLE IF EXISTS order_adjustments CASCADE;
DROP TABLE IF EXISTS order_status_events CASCADE;
DROP TABLE IF EXISTS order_addresses CASCADE;
DROP TABLE IF EXISTS order_discounts CASCADE;
DROP TABLE IF EXISTS order_shipping_lines CASCADE;
DROP TABLE IF EXISTS order_tax_lines CASCADE;
DROP TABLE IF EXISTS order_lines CASCADE;
DROP TABLE IF EXISTS orders CASCADE;

-- 9. Carts & Checkout Sessions
DROP TABLE IF EXISTS checkout_sessions CASCADE;
DROP TABLE IF EXISTS cart_adjustments CASCADE;
DROP TABLE IF EXISTS cart_lines CASCADE;
DROP TABLE IF EXISTS carts CASCADE;

-- 8. Promotions & Coupons
DROP TABLE IF EXISTS coupon_codes CASCADE;
DROP TABLE IF EXISTS promotion_rules CASCADE;
DROP TABLE IF EXISTS promotions CASCADE;

-- 7. Shipping & Tax Primitives
DROP TABLE IF EXISTS tax_rules CASCADE;
DROP TABLE IF EXISTS tax_zones CASCADE;
DROP TABLE IF EXISTS shipping_rates CASCADE;
DROP TABLE IF EXISTS shipping_methods CASCADE;
DROP TABLE IF EXISTS shipping_zones CASCADE;

-- 6. Inventory & Reservation Engine
DROP TABLE IF EXISTS inventory_movements CASCADE;
DROP TABLE IF EXISTS inventory_reservations CASCADE;
DROP TABLE IF EXISTS inventory_balances CASCADE;
DROP TABLE IF EXISTS inventory_items CASCADE;
DROP TABLE IF EXISTS inventory_locations CASCADE;

-- 5. Pricing & Currency Conversion
DROP TABLE IF EXISTS exchange_rate_snapshots CASCADE;
DROP TABLE IF EXISTS price_rules CASCADE;
DROP TABLE IF EXISTS prices CASCADE;
DROP TABLE IF EXISTS price_lists CASCADE;

-- 4. Catalog & PIM
DROP TABLE IF EXISTS attribute_values CASCADE;
DROP TABLE IF EXISTS attribute_definitions CASCADE;
DROP TABLE IF EXISTS product_media CASCADE;
DROP TABLE IF EXISTS variant_option_values CASCADE;
DROP TABLE IF EXISTS product_variants CASCADE;
DROP TABLE IF EXISTS product_options CASCADE;
DROP TABLE IF EXISTS product_categories CASCADE;
DROP TABLE IF EXISTS products CASCADE;
DROP TABLE IF EXISTS categories CASCADE;

-- 3. Customers & Privacy
DROP TABLE IF EXISTS customer_consents CASCADE;
DROP TABLE IF EXISTS customer_addresses CASCADE;
DROP TABLE IF EXISTS customers CASCADE;

-- 2. Identity, Auth, MFA & RBAC
DROP TABLE IF EXISTS api_keys CASCADE;
DROP TABLE IF EXISTS sessions CASCADE;
DROP TABLE IF EXISTS staff_memberships CASCADE;
DROP TABLE IF EXISTS role_permissions CASCADE;
DROP TABLE IF EXISTS roles CASCADE;
DROP TABLE IF EXISTS mfa_factors CASCADE;
DROP TABLE IF EXISTS users CASCADE;

-- 1. Store & Channels
DROP TABLE IF EXISTS store_settings CASCADE;
DROP TABLE IF EXISTS storefront_domains CASCADE;
DROP TABLE IF EXISTS sales_channels CASCADE;
DROP TABLE IF EXISTS locales CASCADE;
DROP TABLE IF EXISTS stores CASCADE;

-- 0. Foundation
DROP TABLE IF EXISTS schema_version CASCADE;
DROP TABLE IF EXISTS currencies CASCADE;

COMMIT;
