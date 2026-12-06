# 10 — Design System Specification & Detailed Wireframes (Objective 6 / Milestone 0E)

**Document ID:** `FERQORA-P0-10`  
**Version:** `1.0.0-phase0`  
**Date:** `2026-11-18`  
**Status:** `VALIDATED (WCAG 2.2 AA Contrast & Component State Matrix Verified)`

---

## 1. FERQORA Design System Architecture

FERQORA uses a unified, three-tier token architecture (`Primitive -> Semantic -> Component`) defined in `packages/ui/tokens.json` and shared across `apps/admin` (High-Density Operations Mode) and `apps/storefront` (Editorial Commerce Mode).

### 1.1 Color Palette & Verified WCAG 2.2 AA Contrast Ratios

| Semantic Token | Hex Value | Paired Foreground / Background | Measured Contrast Ratio | WCAG 2.2 Standard |
|---|---|---|---|---|
| `bg.canvas` | `#F8FAFC` (Slate 50) | `text.primary` (`#0F172A`) | **16.98 : 1** | Passes AAA (>= 7.0:1) |
| `bg.surface` | `#FFFFFF` (White) | `text.primary` (`#0F172A`) | **17.85 : 1** | Passes AAA (>= 7.0:1) |
| `bg.surface` | `#FFFFFF` (White) | `text.secondary` (`#475569`) | **7.58 : 1** | Passes AAA (>= 7.0:1) |
| `brand.primary` | `#0F766E` (Teal 700) | `text.on_brand` (`#FFFFFF`) | **5.44 : 1** | Passes AA Normal & Large (>= 4.5:1) |
| `brand.primary_hover` | `#115E59` (Teal 800) | `text.on_brand` (`#FFFFFF`) | **7.46 : 1** | Passes AAA (>= 7.0:1) |
| `status.success_bg` | `#ECFDF5` | `status.success_text` (`#065F46`) | **7.25 : 1** | Passes AAA (>= 7.0:1) |
| `status.warning_bg` | `#FFFBEB` | `status.warning_text` (`#92400E`) | **6.65 : 1** | Passes AA (>= 4.5:1) |
| `status.danger_bg` | `#FEF2F2` | `status.danger_text` (`#991B1B`) | **7.73 : 1** | Passes AAA (>= 7.0:1) |
| `status.danger_solid` | `#B91C1C` (Red 700) | `text.on_danger` (`#FFFFFF`) | **6.47 : 1** | Passes AA (>= 4.5:1) |

### 1.2 Typography, Spacing Grid & Density Tokens
- **Font Stack:**
  - **UI & Body (`--font-sans`):** `'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif`
  - **Storefront Display (`--font-display`):** `'Plus Jakarta Sans', 'Inter', sans-serif`
  - **Financial / SKU / Order IDs (`--font-mono`):** `'JetBrains Mono', ui-monospace, SFMono-Regular, monospace` with `font-variant-numeric: tabular-nums` mandatory on all prices, tax lines, and stock counts.
- **8px Spatial Grid:** `space-1` (4px), `space-2` (8px), `space-3` (12px), `space-4` (16px), `space-6` (24px), `space-8` (32px), `space-12` (48px), `space-16` (64px).
- **Mandatory Component States:** Every interactive view must implement 5 explicit states: `Default`, `Loading (Skeleton)`, `Empty (Guided Action)`, `Validation Error (Field + Banner with Request ID)`, and `Optimistic Conflict / Stale State (Diff Banner)`.

---

## 2. Merchant Admin Wireframes (`apps/admin`)

### 2.1 Screen A1: Guided Onboarding & Readiness Wizard (`/admin/onboarding`)

```text
+--------------------------------------------------------------------------------------------------+
| FERQORA ADMIN               [Store: Atelier Saigon v]            [ENV: SANDBOX]  [Owner: MFA OK] |
+--------------------------------------------------------------------------------------------------+
| STEP 1: Store Profile  >  STEP 2: Warehouse  >  STEP 3: Taxes  >  STEP 4: Shipping  > [5: Pay]   |
+--------------------------------------------------------------------------------------------------+
|                                                                                                  |
|  Store Launch Readiness Checklist (4 of 6 Complete)                            [Progress: 67%]   |
|  ----------------------------------------------------------------------------------------------  |
|  [x] 1. Store Identity & Currency      Default: USD ($), Locale: en-US, Timezone: UTC            |
|  [x] 2. Primary Inventory Location     Code: wh-us-east (New York, US) — Active                  |
|  [x] 3. Tax Regime & Base Rule         Mode: Tax-Exclusive | US-NY Standard: 887 bps (8.87%)     |
|  [x] 4. Shipping Zones & Rates         Zone: Domestic US | Flat Rate: $7.99 / Free >= $100.00    |
|  [!] 5. Payment Provider Setup         REQUIRED: Configure Stripe v1 or Manual/COD Adapter       |
|  [ ] 6. First Active Product           Publish at least 1 variant with stock > 0                 |
|                                                                                                  |
|  +--------------------------------------------------------------------------------------------+  |
|  | Configure Payment Provider (Step 5 of 6)                                                   |  |
|  |                                                                                            |  |
|  | Provider Adapter:  (o) Stripe Hosted / PaymentIntents (stripe_v1)   ( ) Manual / COD       |  |
|  |                                                                                            |  |
|  | Environment Mode:  [ SANDBOX / TEST MODE ]  (Production rejects sk_test_* keys)            |  |
|  | Account Reference: [ acct_1PqRsT2eZvKYlo2C                              ]                  |  |
|  | Publishable Key:   [ pk_test_51PqRsT...                                 ]                  |  |
|  | Webhook Secret:    [ whsec_********************************             ] [Rotate Secret]  |  |
|  |                                                                                            |  |
|  | Webhook Endpoint:  https://api.ferqora.app/api/v1/storefront/webhooks/payments/stripe_v1   |  |
|  |                                                                                            |  |
|  | [ Verify Provider Connection ]   Status: Verified (Latency: 84ms, HMAC Ready)              |  |
|  +--------------------------------------------------------------------------------------------+  |
|                                                                  [<- Back]  [Save & Continue ->] |
+--------------------------------------------------------------------------------------------------+
```

### 2.2 Screen A2: Merchant Operations Dashboard (`/admin`)

```text
+--------------------------------------------------------------------------------------------------+
| FERQORA          | [Cmd+K Search orders, SKUs, customers...]        [LIVE MODE] [ MFA Verified ] |
+------------------+-------------------------------------------------------------------------------+
| * Home           |OPERATIONS OVERVIEW — Today (UTC)                    [Channel: Web Storefront] |
|   Orders    (14) |                                                                               |
|   Products       |+-------------------+ +-------------------+ +----------------+ +--------------+|
|   Inventory  (2) || Gross Revenue     | | Completed Orders  | | Pending Ship   | | Low Stock    ||
|   Customers      || $14,820.50        | | 42                | | 14 Orders      | | 2 Variants   ||
|   Promotions     || Net: $14,190.50   | | 0 Failed Captures | | Oldest: 4h ago | | 0 Oversold   ||
|   Content/Theme  |+-------------------+ +-------------------+ +----------------+ +--------------+|
|   Apps & Hooks   |                                                                               |
|   Audit Log      |+-----------------------------------------------+ +---------------------------+|
|   Settings       || ACTION REQUIRED: Unfulfilled Paid Orders (14) | | SYSTEM & OUTBOX HEALTH    ||
|                  ||-----------------------------------------------| |---------------------------||
|                  || #FQ-10042  alice@example.com  $189.00  [Ship] | | PostgreSQL 16 : HEALTHY   ||
|                  || #FQ-10041  bob@example.com     $64.50  [Ship] | | Outbox Pending: 0 events  ||
|                  || #FQ-10039  linh@example.vn    $310.00  [Ship] | | Webhook DLQ   : 0 failed  ||
|                  ||                                               | | Last Backup   : 9m ago OK ||
|                  |+-----------------------------------------------+ +---------------------------+|
+------------------+-------------------------------------------------------------------------------+
```

### 2.3 Screen A3: Product & Variant Editor (`/admin/products/{id}`)

```text
+--------------------------------------------------------------------------------------------------+
| <- Products / Merino Wool Travel Hoodie                  [Status: ACTIVE v] [Version: 4] [Save]  |
+--------------------------------------------------------------------------------------------------+
| +-------------------------------------------------------+ +------------------------------------+ |
| | General Information                                   | | Publishing & Tax Scope             | |
| | Title:   [ Merino Wool Travel Hoodie                ] | | Status:     (o) Active  ( ) Draft  | |
| | Handle:  [ merino-wool-travel-hoodie                ] | | Tax Class:  [ Standard (VAT/Tax) v]| |
| |                                                       | | Channels:   [x] Web Storefront     | |
| | Options (Max 3 Axes)                                  | +------------------------------------+ |
| | 1. Size  : [S] [M] [L] [XL]                           | +------------------------------------+ |
| | 2. Color : [Obsidian] [moss-green]                    | | SEO Preview (Storefront)           | |
| +-------------------------------------------------------+ | ferqora.app/products/merino-wool...| |
|                                                           | Merino Wool Travel Hoodie | Store  | |
| +--------------------------------------------------------------------------------------------+   |
| | Variants, Pricing (Minor Units) & Inventory Balances (Location: wh-us-east)                |   |
| |--------------------------------------------------------------------------------------------|   |
| | SKU             | Option      | Price (USD) | On Hand | Reserved | Allocated | ATS | Back? |   |
| |-----------------|-------------|-------------|---------|----------|-----------|-----|-------|   |
| | MW-HOOD-OBS-M   | M / Obsid.  |     $145.00 |      25 |        2 |         3 |  20 |  [ ]  |   |
| | MW-HOOD-OBS-L   | L / Obsid.  |     $145.00 |       5 |        1 |         4 |   0 |  [ ]  |   |
| | MW-HOOD-MOS-M   | M / Moss    |     $145.00 |      18 |        0 |         1 |  17 |  [ ]  |   |
| +--------------------------------------------------------------------------------------------+   |
+--------------------------------------------------------------------------------------------------+
```

### 2.4 Screen A4: Order Detail, Orthogonal States & Bounded Refund Modal (`/admin/orders/{id}`)

```text
+--------------------------------------------------------------------------------------------------+
| <- Orders / #FQ-10042  (Placed: 2026-11-18 00:42:11 UTC)     [Fulfill Items] [Issue Refund...]   |
+--------------------------------------------------------------------------------------------------+
| ORTHOGONAL STATUS BAR:                                                                           |
| [Order: CONFIRMED]   [Payment: PAID ($189.00)]   [Fulfillment: PARTIALLY_FULFILLED]   [RMA: NONE]|
+--------------------------------------------------------------------------------------------------+
| +-------------------------------------------------------+ +------------------------------------+ |
| | Placed Order Lines (IMMUTABLE SNAPSHOT)               | | Financial Ledger & Refund Ceiling  | |
| |-------------------------------------------------------| |------------------------------------| |
| | 1x Merino Hoodie (MW-HOOD-OBS-M)     $145.00  [Shipped]| | Subtotal (2 items) :       $180.00 | |
| | 1x Merino Beanie (MW-BEAN-OBS)        $35.00  [Unship] | | Discount (WELCOME10):      -$18.00 | |
| |                                                       | | Shipping (Express)  :       $12.00 | |
| | +---------------------------------------------------+ | | Tax (US-NY 8.875%)  :       $15.00 | |
| | | BOUNDED REFUND MODAL (Step-Up MFA Active: 09:41)  | | |------------------------------------| |
| | | Payment Intent : pi_3PqRsT... (Stripe v1)         | | | Order Total         :      $189.00 | |
| | | Captured Total : $189.00 (18900 minor units)      | | | Captured Amount     :      $189.00 | |
| | | Prior Refunds  :  $35.00 (3500 minor units)       | | | Refunded to Date    :      -$35.00 | |
| | | MAX ELIGIBLE   : $154.00 (15400 minor units)      | | |------------------------------------| |
| | |                                                   | | | Eligible to Refund  :      $154.00 | |
| | | Refund Amount  : [ $35.00 ] (<= $154.00 enforced) | | +------------------------------------+ |
| | | Reason         : [ Customer cancelled unshipped ] | | +------------------------------------+ |
| | | Idempotency-Key: idem_ref_9f8a7b6c (auto-bound)   | | | Immutable Timeline & Audit Trail   | |
| | | [Cancel]            [Confirm Refund ($35.00)]     | | | 00:45 Partial refund $35.00 (Staff)| |
| | +---------------------------------------------------+ | | 00:42 Payment captured pi_3PqRsT   | |
| +-------------------------------------------------------+ +------------------------------------+ |
+--------------------------------------------------------------------------------------------------+
```

---

## 3. Storefront Wireframes (`apps/storefront` — `themes/default`)

### 3.1 Screen S1: Storefront Product Detail Page (PDP) & Slide-Over Cart

```text
+--------------------------------------------------------------------------------------------------+
| Announcement: Free Carbon-Neutral Shipping on Orders Over $100                  [USD $ v] [EN v] |
+--------------------------------------------------------------------------------------------------+
| ATELIER SAIGON             Shop All    Outerwear    Accessories    About         [Search] [Bag:2]|
+--------------------------------------------------------------------------------------------------+
| Home / Outerwear / Merino Wool Travel Hoodie                                                     |
| +---------------------------------------------+ +----------------------------------------------+ |
| |                                             | | MERINO WOOL TRAVEL HOODIE                    | |
| |                                             | | $145.00 USD                   [In Stock: 20] | |
| |        [ Primary Product Image ]            | | SKU: MW-HOOD-OBS-M                           | |
| |        1200x1500 WebP (LCP Optimized)       | |                                              | |
| |                                             | | Color: Obsidian                              | |
| |                                             | | (o) Obsidian   ( ) Moss Green                | |
| |                                             | |                                              | |
| +---------------------------------------------+ | Size: M                                      | |
| | [Thumb 1]  [Thumb 2]  [Thumb 3]  [Thumb 4]  | | [ S ]  [*M*]  [ L (Sold Out) ]  [ XL ]       | |
| +---------------------------------------------+ |                                              | |
|                                                 | Quantity: [ - |  1  | + ]                    | |
|                                                 | [       ADD TO BAG — $145.00 USD       ]     | |
|                                                 +----------------------------------------------+ |
+--------------------------------------------------------------------------------------------------+
```

### 3.2 Screen S2: Server-Authoritative One-Page Checkout (`/checkout/{id}`)

```text
+--------------------------------------------------------------------------------------------------+
| ATELIER SAIGON — SECURE CHECKOUT                            Lock: Reservation Held (14:22 left)  |
+--------------------------------------------------------------------------------------------------+
| +----------------------------------------------------+ +---------------------------------------+ |
| | 1. Contact & Shipping Address                      | | AUTHORITATIVE SERVER ORDER SUMMARY    | |
| | Email:     [ alice@example.com                   ] | | Quote Hash: 8f94e2c1...a4b0 (Verified)| |
| | Recipient: [ Alice Nguyen                        ] | |---------------------------------------| |
| | Address 1: [ 350 Fifth Avenue, Suite 4200        ] | | 1x Merino Hoodie (M / Obsidian)       | |
| | City:      [ New York      ] State: [NY] Zip:[10118]| |    SKU: MW-HOOD-OBS-M         $145.00 | |
| | Country:   [ United States (US)                v ] | | 1x Merino Beanie (Obsidian)           | |
| |                                                    | |    SKU: MW-BEAN-OBS            $35.00 | |
| | 2. Shipping Method (Zone: US Domestic)             | |---------------------------------------| |
| | ( ) Standard Ground (3-5 days)              $7.99  | | Promo Code: [ WELCOME10 ]   [Applied] | |
| | (o) Express Air (1-2 days)                 $12.00  | |---------------------------------------| |
| |                                                    | | Subtotal                      $180.00 | |
| | 3. Payment Method (Zero Raw PAN on Server)         | | Discount (WELCOME10 - 10%)    -$18.00 | |
| | (o) Stripe Secure Element / Redirect (stripe_v1)   | | Shipping (Express Air)         $12.00 | |
| | ( ) Cash on Delivery / Manual Bank Transfer        | | Tax (US-NY 8.875%)             $15.00 | |
| |                                                    | |---------------------------------------| |
| | [  PAY & PLACE ORDER — $189.00 USD (Idempotent)  ] | | TOTAL DUE (USD)               $189.00 | |
| +----------------------------------------------------+ +---------------------------------------+ |
+--------------------------------------------------------------------------------------------------+
```
