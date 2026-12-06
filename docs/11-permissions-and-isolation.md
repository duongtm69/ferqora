# 11 — RBAC Permission Matrix, Extension Scopes & SaaS Isolation Boundaries (Objective 7)

**Document ID:** `FERQORA-P0-11`  
**Version:** `1.0.0-phase0`  
**Date:** `2026-11-18`  
**Status:** `APPROVED FOR PHASE 1 IMPLEMENTATION`

---

## 1. Staff Role-Based Access Control (RBAC) Matrix (`ferqora-identity`)

FERQORA enforces **deny-by-default** authorization at the service boundary (`RbacPolicyEnforcer`). Every admin endpoint requires an authenticated `sessions` record bound to `store_id` via `staff_memberships`.

### 1.1 Built-in System Roles & Permission Scopes

| Permission Scope | Description | `Owner` | `StoreAdmin` | `CatalogManager` | `OrderFulfillmentStaff` | `FinanceAuditor` | `SupportAgent` |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|
| `store.read` | View store settings, channels, readiness | **Y** | **Y** | **Y** | **Y** | **Y** | **Y** |
| `store.manage` | Edit currency, tax mode, domains, delete store | **Y** *(Step-Up)* | **N** | **N** | **N** | **N** | **N** |
| `staff.manage` | Invite/revoke staff, assign roles | **Y** *(Step-Up)* | **Y** *(Step-Up)* | **N** | **N** | **N** | **N** |
| `catalog.read` | View products, variants, categories, media | **Y** | **Y** | **Y** | **Y** | **Y** | **Y** |
| `catalog.write` | Create/edit/publish products & variants | **Y** | **Y** | **Y** | **N** | **N** | **N** |
| `pricing.write` | Modify price lists and variant prices | **Y** | **Y** | **Y** | **N** | **N** | **N** |
| `inventory.read` | View stock balances, reservations, movements | **Y** | **Y** | **Y** | **Y** | **Y** | **Y** |
| `inventory.write` | Manual stock adjustments & location config | **Y** | **Y** | **Y** | **Y** | **N** | **N** |
| `orders.read` | View orders, line snapshots, status history | **Y** | **Y** | **N** | **Y** | **Y** | **Y** |
| `orders.write` | Cancel unshipped orders, edit order notes | **Y** | **Y** | **N** | **Y** | **N** | **Y** |
| `fulfillments.write` | Create fulfillments, pack/ship, add tracking | **Y** | **Y** | **N** | **Y** | **N** | **N** |
| `returns.write` | Approve/inspect RMAs, record restock | **Y** | **Y** | **N** | **Y** | **N** | **Y** |
| `refunds.approve` | Issue partial/full payment refunds | **Y** *(Step-Up)* | **Y** *(Step-Up)* | **N** | **N** | **Y** *(Step-Up)* | **N** |
| `promotions.write` | Create promotions and coupon codes | **Y** | **Y** | **Y** | **N** | **N** | **N** |
| `customers.read` | View customer profiles and order history | **Y** | **Y** | **N** | **N** | **Y** | **Y** |
| `customers.manage` | Trigger GDPR customer PII anonymization | **Y** *(Step-Up)* | **Y** *(Step-Up)* | **N** | **N** | **N** | **N** |
| `themes.write` | Edit and publish theme settings & pages | **Y** | **Y** | **Y** | **N** | **N** | **N** |
| `apps.manage` | Install/revoke apps, rotate webhook secrets | **Y** *(Step-Up)* | **Y** *(Step-Up)* | **N** | **N** | **N** | **N** |
| `payments.manage` | Configure Stripe/payment provider credentials | **Y** *(Step-Up)* | **N** | **N** | **N** | **N** | **N** |
| `audit.read` | Read immutable `audit_events` log | **Y** | **Y** | **N** | **N** | **Y** | **N** |

> **Step-Up Authentication (`*(Step-Up)*`):** Requires `sessions.step_up_verified_until > now()` (fresh TOTP verification within the last 15 minutes).

---

## 2. Out-of-Process Extension App Capability Matrix (`app_grants`)

Extension apps (`installed_apps`) can ONLY request the following bounded scopes. They can **never** be granted `payments.manage`, `refunds.approve`, `staff.manage`, or `store.manage`:

| App Scope | Allowed `/api/v1/integrations/*` Endpoints | Allowed Webhook Subscriptions | Forbidden Actions |
|---|---|---|---|
| `catalog.read` | `GET /integrations/catalog/products` | `product.published.v1`, `product.archived.v1`, `variant.updated.v1` | Cannot view draft products unless `catalog.write` is also granted |
| `catalog.write` | `POST/PATCH /integrations/catalog/products` | Same as `catalog.read` | Cannot delete products with existing order lines |
| `inventory.read` | `GET /integrations/inventory/balances` | `inventory.low_stock.v1`, `inventory.reserved.v1` | Read-only |
| `inventory.write` | `PUT /integrations/inventory/balances` | Same as `inventory.read` | Cannot bypass non-negative ATS constraint or mutate `inventory_movements` history |
| `orders.read` | `GET /integrations/orders` | `order.placed.v1`, `order.confirmed.v1`, `payment.captured.v1`, `refund.succeeded.v1` | Cannot trigger captures, voids, or refunds |
| `fulfillments.write` | `POST /integrations/orders/{id}/fulfillments` | `order.confirmed.v1`, `fulfillment.created.v1` | Cannot ship more units than ordered (`trg_fulfillment_lines_cap`) |
| `customers.read` | `GET /integrations/customers` | `customer.created.v1`, `customer.anonymized.v1` | Must honor `customer.anonymized.v1` within 24 hours |

---

## 3. SaaS Isolation Boundaries (`Phase 7` Ready by Design)

```mermaid
flowchart LR
  subgraph ControlPlane["Ferqora Cloud Control Plane (Future Phase 7)"]
    CP_API["Provisioning & Fleet Orchestrator"]
    CP_BILL["Cloud Subscription Billing<br/>(Isolated Stripe Account)"]
    CP_KMS["Per-Tenant KMS Envelope Keys"]
  end

  subgraph CellA["Tenant Cell A (Merchant A)"]
    API_A["ferqora-api + worker (Tenant A)"]
    PG_A[("Dedicated PostgreSQL DB A<br/>+ Composite store_id FKs")]
    S3_A[("Scoped Bucket Prefix / Key A")]
  end

  subgraph CellB["Tenant Cell B (Merchant B)"]
    API_B["ferqora-api + worker (Tenant B)"]
    PG_B[("Dedicated PostgreSQL DB B<br/>+ Composite store_id FKs")]
    S3_B[("Scoped Bucket Prefix / Key B")]
  end

  CP_API -.->|"Declarative Provision / Upgrade Only<br/>(Zero Default DB Read Access)"| CellA
  CP_API -.->|"Declarative Provision / Upgrade Only<br/>(Zero Default DB Read Access)"| CellB
```

### Mandatory Isolation Invariants
1. **Database-Per-Tenant Default (`ADR-008`):** Each Cloud merchant receives an isolated PostgreSQL database instance/catalog with unique database credentials and a separate KMS encryption key (`FERQORA_MASTER_KEY`).
2. **Composite `(store_id, id)` Foreign Keys Inside Every Database:** Even when a single merchant operates multiple stores (`Store 1: Retail US`, `Store 2: Wholesale EU`) inside one self-hosted or Cloud database, all 130 foreign keys enforce `store_id` equality across joins.
3. **Control Plane Outage Survival:** A tenant's `ferqora-api`, `ferqora-worker`, and `apps/storefront` have zero runtime calls to the Cloud Control Plane during browsing, cart, checkout, payment, or fulfillment.
4. **Zero Default Support Impersonation:** Ferqora Cloud operators cannot read merchant orders or customer PII unless the merchant Owner explicitly grants a time-bounded support grant (max 4 hours), which writes an immutable `audit_events` entry on every read.
