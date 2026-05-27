# TMCP Commerce Extension Protocol

**Document ID:** TMCP-003  
**Category:** Proposed Standard  
**Date:** May 2026  
**Authors:** Ezeani Emmanuel  
**Handle:** @mona:tween.im  
**Extends:** TMCP-001

---

## Abstract

This document specifies the TMCP Commerce Extension, an extension to the Tween Mini-App Communication Protocol (TMCP) for standalone ecommerce. The extension defines merchant onboarding, storefronts, product catalogs, inventory, carts, checkout, orders, payment linkage, refunds, fulfillment, webhooks, and Matrix commerce events.

The Commerce Extension is independent from the TMCP Social Video Extension. Implementations MAY expose commerce objects inside social, chat, mini-app, or native marketplace surfaces, but commerce operations MUST function without requiring social video capabilities.

---

## Status of This Memo

This document specifies a Proposed Standard protocol for the Tween community and requests discussion and suggestions for improvement. Distribution of this memo is unlimited.

---

## Copyright Notice

Copyright (c) 2026 Tween IM. All rights reserved.

---

## Table of Contents

1. [Introduction](#1-introduction)
2. [Architecture Overview](#2-architecture-overview)
3. [Data Model](#3-data-model)
4. [Authorization Scopes](#4-authorization-scopes)
5. [Commerce API Endpoints](#5-commerce-api-endpoints)
6. [Checkout and Payment Binding](#6-checkout-and-payment-binding)
7. [Order State Machine](#7-order-state-machine)
8. [Matrix Events](#8-matrix-events)
9. [Webhook Events](#9-webhook-events)
10. [Client Bridge Extensions](#10-client-bridge-extensions)
11. [Social Integration Points](#11-social-integration-points)
12. [Security and Compliance](#12-security-and-compliance)
13. [Error Codes](#13-error-codes)
14. [IANA Considerations](#14-iana-considerations)
15. [References](#15-references)
16. [Appendix: Protocol Flow Examples](#16-appendix-protocol-flow-examples)

---

## 1. Introduction

### 1.1 Motivation

TMCP-001 defines the base mini-app, wallet, payment, webhook, storage, Matrix event, and official app lifecycle protocols. Commerce requires a higher-level protocol above payments: merchants need catalogs, products, inventory, carts, checkout sessions, orders, fulfillment, refund linkage, and reliable webhook delivery. This extension defines those contracts while reusing TMCP-001 payment authorization and wallet settlement.

### 1.2 Design Goals

**MUST Requirements:**

- Support standalone ecommerce independent from social features
- Support merchants, storefronts, products, inventory, carts, checkout, orders, refunds, and fulfillment
- Bind checkout to TMCP-001 mini-app payment flows
- Use TMCP scopes for commerce authorization
- Use idempotency for all mutating order and checkout operations
- Emit Matrix events for commerce cards, receipts, and order status where applicable
- Deliver signed webhooks to hybrid or confidential commerce clients

**SHOULD Requirements:**

- Support official and third-party merchant mini-apps
- Support product cards shared into Matrix rooms
- Support order status synchronization across devices
- Support commerce references from social video, chat, search, and storefront surfaces
- Support partial refunds and partial fulfillment when merchant policy allows

### 1.3 Scope

This extension defines:

- Merchant and storefront protocol entities
- Product, SKU, inventory, cart, checkout, and order entities
- Commerce API endpoints exposed by TMCP Server
- Internal Commerce Service responsibilities
- Scope definitions for commerce capabilities
- Matrix commerce event payloads
- Webhook payloads for merchant backends
- Payment binding to TMCP-001 Payment Protocol

This extension does NOT define:

- Warehouse management internals
- Tax calculation provider internals
- Shipping carrier integration specifics
- Merchant business approval policy beyond protocol states
- Social video ranking or engagement behavior

---

## 2. Architecture Overview

### 2.1 System Components

```
┌─────────────────────────────────────────────────────────────────────┐
│                         Tween Client                                │
│  - Native commerce surfaces                                         │
│  - TMCP mini-app runtime                                            │
│  - Wallet authorization UI                                          │
│  - Matrix event rendering                                           │
└──────────────────────────────┬──────────────────────────────────────┘
                               │ TEP Token / JSON-RPC
                               ▼
┌─────────────────────────────────────────────────────────────────────┐
│                         TMCP Server                                 │
│  - Validates TEP tokens and scopes                                  │
│  - Coordinates checkout and payments                                │
│  - Emits m.tween.commerce.* and m.tween.payment.* events             │
│  - Delivers signed webhooks                                         │
└───────────────┬──────────────────────────┬──────────────────────────┘
                │                          │
                ▼                          ▼
┌──────────────────────────┐    ┌─────────────────────────────────────┐
│ Commerce Service         │    │ Wallet Service                       │
│ - Merchants              │    │ - Payment authorization              │
│ - Catalogs               │    │ - Settlement                         │
│ - Carts                  │    │ - Refunds                            │
│ - Orders                 │    │ - Transaction history                 │
└───────────────┬──────────┘    └─────────────────────────────────────┘
                │
                ▼
┌─────────────────────────────────────────────────────────────────────┐
│ Merchant Backend / Mini-App                                         │
│ - Product management                                                │
│ - Fulfillment                                                       │
│ - Webhook handling                                                  │
└─────────────────────────────────────────────────────────────────────┘
```

### 2.2 TMCP Server Role

The TMCP Server MUST:

1. Validate TEP tokens and Commerce scopes.
2. Validate mini-app registration and client type for merchant operations.
3. Coordinate checkout payment requests through TMCP-001 Payment Protocol.
4. Emit commerce and payment Matrix events where applicable.
5. Deliver signed webhooks to merchant backends.
6. Enforce idempotency for checkout, order, refund, and fulfillment operations.

### 2.3 Commerce Service Role

The Commerce Service MUST:

1. Store merchant, storefront, product, SKU, inventory, cart, checkout, and order state.
2. Enforce merchant ownership and buyer authorization.
3. Reserve inventory during checkout according to policy.
4. Bind orders to payment state.
5. Track refund and fulfillment state.
6. Provide stable commerce object IDs for other TMCP extensions.

### 2.4 Merchant Backend Role

Merchant backends MAY:

- Manage catalog data through Commerce APIs.
- Receive signed webhooks.
- Update fulfillment state.
- Request refunds subject to policy.
- Render commerce mini-app surfaces through TMCP-001 mini-app runtime.

Merchant backends MUST authenticate using their registered confidential or hybrid backend credentials when performing server-side operations.

---

## 3. Data Model

### 3.1 Merchant

```typescript
interface Merchant {
  id: string;
  miniapp_id: string;
  owner_user_id?: string;
  display_name: string;
  status: MerchantStatus;
  wallet_id: string;
  webhook_url?: string;
  created_at: string;
  updated_at: string;
}

type MerchantStatus = "pending_review" | "active" | "suspended" | "closed";
```

### 3.2 Storefront

```typescript
interface Storefront {
  id: string;
  merchant_id: string;
  slug: string;
  display_name: string;
  description?: string;
  status: "draft" | "published" | "suspended";
  created_at: string;
  updated_at: string;
}
```

### 3.3 Product and SKU

```typescript
interface Product {
  id: string;
  merchant_id: string;
  storefront_id?: string;
  title: string;
  description?: string;
  media_urls: string[];
  status: ProductStatus;
  skus: SKU[];
  created_at: string;
  updated_at: string;
}

interface SKU {
  id: string;
  product_id: string;
  title?: string;
  price: Money;
  inventory: Inventory;
  attributes?: Record<string, string>;
}

interface Money {
  amount: string;
  currency: string;
}

interface Inventory {
  status: "in_stock" | "low_stock" | "out_of_stock" | "preorder";
  quantity_available?: number;
}

type ProductStatus = "draft" | "active" | "archived" | "rejected";
```

### 3.4 Cart

```typescript
interface Cart {
  id: string;
  buyer_user_id: string;
  merchant_id: string;
  status: "active" | "checked_out" | "abandoned";
  items: CartItem[];
  totals: CartTotals;
  created_at: string;
  updated_at: string;
}

interface CartItem {
  id: string;
  sku_id: string;
  quantity: number;
  unit_price: Money;
  line_total: Money;
}

interface CartTotals {
  subtotal: Money;
  tax?: Money;
  shipping?: Money;
  discount?: Money;
  total: Money;
}
```

### 3.5 CheckoutSession

```typescript
interface CheckoutSession {
  id: string;
  cart_id: string;
  buyer_user_id: string;
  merchant_id: string;
  status: CheckoutStatus;
  payment_id?: string;
  order_id?: string;
  expires_at: string;
  created_at: string;
  updated_at: string;
}

type CheckoutStatus =
  | "created"
  | "inventory_reserved"
  | "payment_pending"
  | "payment_authorized"
  | "completed"
  | "expired"
  | "cancelled"
  | "failed";
```

### 3.6 Order

```typescript
interface Order {
  id: string;
  merchant_id: string;
  buyer_user_id: string;
  payment_id: string;
  status: OrderStatus;
  items: OrderItem[];
  totals: CartTotals;
  fulfillment_status: FulfillmentStatus;
  created_at: string;
  updated_at: string;
}

interface OrderItem {
  sku_id: string;
  product_id: string;
  title: string;
  quantity: number;
  unit_price: Money;
  line_total: Money;
}

type OrderStatus =
  | "pending_payment"
  | "paid"
  | "processing"
  | "fulfilled"
  | "cancelled"
  | "refunded"
  | "partially_refunded";

type FulfillmentStatus =
  | "not_required"
  | "unfulfilled"
  | "partially_fulfilled"
  | "fulfilled"
  | "failed";
```

---

## 4. Authorization Scopes

### 4.1 Scope Definitions

| Scope | Description | Sensitivity | User Approval |
|-------|-------------|-------------|---------------|
| `commerce:read` | Browse storefronts, products, and own orders | Low | Yes |
| `commerce:cart` | Create and update buyer carts | Medium | Yes |
| `commerce:checkout` | Create checkout sessions and bind payments | High | Yes |
| `commerce:orders` | Read and manage own buyer orders | Medium | Yes |
| `commerce:merchant` | Manage merchant catalog, inventory, and fulfillment | High | Merchant approval |
| `commerce:admin` | Review, suspend, or administer commerce objects | Critical | Admin only |

### 4.2 Scope Requirements

| Operation | Required Scope | Additional Checks |
|-----------|----------------|-------------------|
| Browse products | `commerce:read` | Product active and merchant active |
| Create/update cart | `commerce:cart` | Buyer owns cart |
| Create checkout | `commerce:checkout` | Buyer owns cart |
| Authorize payment | `wallet:pay` | Native payment confirmation required |
| Get own order | `commerce:orders` | Buyer owns order |
| Manage catalog | `commerce:merchant` | Merchant owns product |
| Update fulfillment | `commerce:merchant` | Merchant owns order |
| Issue refund | `commerce:merchant` plus payment policy | Merchant owns order |
| Admin moderation | `commerce:admin` | Admin context required |

---

## 5. Commerce API Endpoints

All endpoints require `Authorization: Bearer <TEP_TOKEN>` unless backend client authentication is explicitly specified.

### 5.1 Create Merchant

```http
POST /api/v1/commerce/merchants HTTP/1.1
Host: tmcp.example.com
Authorization: Bearer <TEP_TOKEN>
Content-Type: application/json

{
  "miniapp_id": "ma_tweenshop",
  "display_name": "Tween Shop",
  "webhook_url": "https://api.shop.example.com/webhooks/tmcp",
  "idempotency_key": "uuid-merchant-001"
}
```

**Required Scope:** `commerce:merchant`

**Response:**

```json
{
  "merchant_id": "mch_abc123",
  "status": "pending_review",
  "wallet_id": "tw_merchant_001",
  "created_at": "2026-05-27T12:00:00Z"
}
```

### 5.2 Create Product

```http
POST /api/v1/commerce/products HTTP/1.1
Host: tmcp.example.com
Authorization: Bearer <TEP_TOKEN>
Content-Type: application/json

{
  "merchant_id": "mch_abc123",
  "title": "Wireless Earbuds",
  "description": "Noise cancelling earbuds",
  "media_urls": ["mxc://tween.example/product_earbuds"],
  "skus": [
    {
      "title": "Black",
      "price": {
        "amount": "49900",
        "currency": "NGN"
      },
      "inventory": {
        "status": "in_stock",
        "quantity_available": 100
      }
    }
  ],
  "idempotency_key": "uuid-product-001"
}
```

**Required Scope:** `commerce:merchant`

### 5.3 Browse Products

```http
GET /api/v1/commerce/products?merchant_id=mch_abc123&limit=20&cursor=cur_abc HTTP/1.1
Host: tmcp.example.com
Authorization: Bearer <TEP_TOKEN>
```

**Required Scope:** `commerce:read`

**Response:**

```json
{
  "products": [
    {
      "product_id": "prod_123",
      "merchant_id": "mch_abc123",
      "title": "Wireless Earbuds",
      "media_urls": ["mxc://tween.example/product_earbuds"],
      "price_range": {
        "min": {
          "amount": "49900",
          "currency": "NGN"
        },
        "max": {
          "amount": "49900",
          "currency": "NGN"
        }
      },
      "status": "active"
    }
  ],
  "next_cursor": "cur_def",
  "has_more": true
}
```

### 5.4 Get Product

```http
GET /api/v1/commerce/products/{product_id} HTTP/1.1
Host: tmcp.example.com
Authorization: Bearer <TEP_TOKEN>
```

**Required Scope:** `commerce:read`

### 5.5 Create Cart

```http
POST /api/v1/commerce/carts HTTP/1.1
Host: tmcp.example.com
Authorization: Bearer <TEP_TOKEN>
Content-Type: application/json

{
  "merchant_id": "mch_abc123",
  "idempotency_key": "uuid-cart-001"
}
```

**Required Scope:** `commerce:cart`

### 5.6 Add or Update Cart Item

```http
PUT /api/v1/commerce/carts/{cart_id}/items/{sku_id} HTTP/1.1
Host: tmcp.example.com
Authorization: Bearer <TEP_TOKEN>
Content-Type: application/json

{
  "quantity": 2,
  "idempotency_key": "uuid-cart-item-001"
}
```

**Required Scope:** `commerce:cart`

### 5.7 Create Checkout Session

```http
POST /api/v1/commerce/checkouts HTTP/1.1
Host: tmcp.example.com
Authorization: Bearer <TEP_TOKEN>
Content-Type: application/json

{
  "cart_id": "cart_abc123",
  "return_url": "tween://commerce/checkout/complete",
  "idempotency_key": "uuid-checkout-001"
}
```

**Required Scope:** `commerce:checkout`

**Response:**

```json
{
  "checkout_id": "chk_abc123",
  "cart_id": "cart_abc123",
  "status": "payment_pending",
  "payment": {
    "payment_id": "pay_abc123",
    "amount": "99800",
    "currency": "NGN",
    "expires_at": "2026-05-27T12:15:00Z"
  },
  "expires_at": "2026-05-27T12:15:00Z"
}
```

### 5.8 Complete Checkout

Checkout completion occurs after TMCP-001 payment authorization completes. Clients or merchant backends MAY query checkout status:

```http
GET /api/v1/commerce/checkouts/{checkout_id} HTTP/1.1
Host: tmcp.example.com
Authorization: Bearer <TEP_TOKEN>
```

**Required Scope:** `commerce:checkout`

### 5.9 Get Order

```http
GET /api/v1/commerce/orders/{order_id} HTTP/1.1
Host: tmcp.example.com
Authorization: Bearer <TEP_TOKEN>
```

**Required Scope:** `commerce:orders`

### 5.10 Update Fulfillment

Merchant backends MAY update fulfillment using backend client authentication:

```http
POST /api/v1/commerce/orders/{order_id}/fulfillment HTTP/1.1
Host: tmcp.example.com
Authorization: Basic base64(ma_shop_001_backend:secret_xyz789)
Content-Type: application/json

{
  "status": "fulfilled",
  "tracking": {
    "carrier": "merchant_delivery",
    "tracking_number": "trk_abc123"
  },
  "idempotency_key": "uuid-fulfillment-001"
}
```

### 5.11 Request Refund

```http
POST /api/v1/commerce/orders/{order_id}/refunds HTTP/1.1
Host: tmcp.example.com
Authorization: Basic base64(ma_shop_001_backend:secret_xyz789)
Content-Type: application/json

{
  "amount": {
    "amount": "49900",
    "currency": "NGN"
  },
  "reason": "customer_request",
  "idempotency_key": "uuid-refund-001"
}
```

Refund execution MUST bind to TMCP-001 Payment Protocol refund requirements.

---

## 6. Checkout and Payment Binding

### 6.1 Checkout Flow

```
Cart active
    |
    v
Checkout created -> Inventory reserved -> Payment pending
                                           |
                                           v
                             TMCP-001 payment authorization
                                           |
                  +------------------------+-----------------------+
                  v                                                v
             Payment completed                              Payment failed
                  |                                                |
                  v                                                v
             Order paid                                      Checkout failed
```

### 6.2 Payment Request Binding

When creating a checkout session, TMCP Server MUST create or reference a TMCP-001 payment request with:

| Field | Requirement |
|-------|-------------|
| `merchant_order_id` | MUST reference checkout or order ID |
| `items` | MUST match cart item snapshot |
| `amount` | MUST match cart total |
| `currency` | MUST match checkout currency |
| `idempotency_key` | MUST be derived from checkout idempotency context |

The order MUST NOT enter `paid` state until payment status is `completed`.

### 6.3 Inventory Reservation

Implementations SHOULD reserve inventory before requesting payment authorization. Inventory reservations MUST expire if checkout expires or payment fails.

---

## 7. Order State Machine

```
pending_payment -> paid -> processing -> fulfilled
       |            |          |             |
       v            v          v             v
   cancelled     refunded   cancelled   partially_refunded
       |
       v
    expired
```

State transitions MUST be monotonic except where refund states annotate a completed order. Servers MUST reject invalid transitions with `ORDER_INVALID_TRANSITION`.

---

## 8. Matrix Events

TMCP defines commerce event types in the `m.tween.commerce.*` namespace.

| Event Type | Purpose |
|------------|---------|
| `m.tween.commerce.product.card` | Product card shared into a room |
| `m.tween.commerce.checkout.created` | Checkout started |
| `m.tween.commerce.order.created` | Order created after payment completion |
| `m.tween.commerce.order.updated` | Order status changed |
| `m.tween.commerce.refund.updated` | Refund status changed |

### 8.1 Product Card Event

```json
{
  "type": "m.tween.commerce.product.card",
  "sender": "@alice:tween.example",
  "content": {
    "msgtype": "m.tween.commerce.product",
    "product_id": "prod_123",
    "merchant_id": "mch_abc123",
    "title": "Wireless Earbuds",
    "image_url": "mxc://tween.example/product_earbuds",
    "price": {
      "amount": "49900",
      "currency": "NGN"
    },
    "actions": [
      {
        "type": "open_product",
        "endpoint": "/api/v1/commerce/products/prod_123"
      }
    ]
  }
}
```

### 8.2 Order Created Event

```json
{
  "type": "m.tween.commerce.order.created",
  "sender": "@_tmcp_commerce:tween.example",
  "content": {
    "msgtype": "m.tween.commerce.order",
    "order_id": "ord_abc123",
    "payment_id": "pay_abc123",
    "merchant_id": "mch_abc123",
    "status": "paid",
    "total": {
      "amount": "99800",
      "currency": "NGN"
    },
    "created_at": "2026-05-27T12:20:00Z"
  }
}
```

### 8.3 Virtual Commerce Bot

TMCP Server SHOULD register a virtual commerce bot user for system-generated commerce notifications.

| Attribute | Value |
|-----------|-------|
| User ID | `@_tmcp_commerce:tween.example` |
| Display Name | `Tween Commerce` |
| Purpose | Order, checkout, refund, and fulfillment notifications |

The virtual commerce bot MUST use the Matrix Application Service token and MUST NOT impersonate merchants or buyers.

---

## 9. Webhook Events

Commerce webhooks extend TMCP-001 hybrid client webhook delivery.

| Event Type | Description |
|------------|-------------|
| `commerce.checkout.created` | Checkout session created |
| `commerce.checkout.expired` | Checkout expired before payment |
| `commerce.order.created` | Order created after payment completion |
| `commerce.order.updated` | Order status changed |
| `commerce.fulfillment.updated` | Fulfillment status changed |
| `commerce.refund.created` | Refund requested |
| `commerce.refund.updated` | Refund status changed |

### 9.1 Webhook Payload

```http
POST /webhooks/tmcp HTTP/1.1
Host: api.shop.example.com
Content-Type: application/json
X-TMCP-Signature: sha256=signature
X-TMCP-Event-Id: evt_abc123
X-TMCP-Timestamp: 1780000000

{
  "event": "commerce.order.created",
  "event_id": "evt_abc123",
  "timestamp": "2026-05-27T12:20:00Z",
  "data": {
    "order_id": "ord_abc123",
    "checkout_id": "chk_abc123",
    "payment_id": "pay_abc123",
    "merchant_id": "mch_abc123",
    "buyer_user_id": "@alice:tween.example",
    "status": "paid"
  }
}
```

Webhook signatures MUST follow TMCP-001 webhook HMAC requirements. Receivers SHOULD implement idempotency using `event_id`.

---

## 10. Client Bridge Extensions

The following JSON-RPC methods extend TMCP-001 Section 10.

| Method | Direction | Required Scope | Description |
|--------|-----------|----------------|-------------|
| `tween.commerce.openProduct` | MA -> Host | `commerce:read` | Open native product details |
| `tween.commerce.shareProduct` | MA -> Host | `commerce:read` | Share product card into Matrix room |
| `tween.commerce.startCheckout` | MA -> Host | `commerce:checkout` | Start native checkout and wallet authorization |
| `tween.commerce.openOrder` | MA -> Host | `commerce:orders` | Open native order details |

### 10.1 Start Checkout Request

```json
{
  "jsonrpc": "2.0",
  "method": "tween.commerce.startCheckout",
  "params": {
    "cart_id": "cart_abc123"
  },
  "id": 1
}
```

The host MUST present native payment authorization before submitting wallet payment authorization.

---

## 11. Social Integration Points

Commerce MAY integrate with social surfaces through stable references.

1. Products, merchants, storefronts, and collections MAY be referenced by social videos.
2. Commerce APIs MUST resolve referenced objects only when the requester has appropriate Commerce scopes.
3. Commerce availability MUST NOT be required for social video playback.
4. Social availability MUST NOT be required for product browsing, cart, checkout, or order flows.
5. Attribution MAY record a source object such as `social_video_id`, but order correctness MUST NOT depend on social engagement state.

### 11.1 Attribution Context

```json
{
  "source": {
    "type": "social_video",
    "id": "vid_abc123"
  }
}
```

Attribution context MUST be treated as metadata. Servers MUST NOT trust client-supplied attribution for payouts or commissions without server-side validation.

---

## 12. Security and Compliance

### 12.1 Buyer Protection

Servers MUST:

- Snapshot cart item names, quantities, and prices at checkout creation.
- Prevent price changes after payment authorization begins.
- Expose order and refund state to the buyer.
- Prevent unauthorized access to other users' orders.

### 12.2 Merchant Controls

Servers MUST:

- Verify merchant ownership before catalog or fulfillment writes.
- Suspend merchant operations when merchant status is `suspended`.
- Maintain audit logs for merchant catalog, inventory, fulfillment, and refund writes.
- Validate webhook URLs use HTTPS.

### 12.3 Payment Security

Commerce checkout MUST reuse TMCP-001 payment authorization requirements. The Commerce Extension MUST NOT define a separate payment authorization mechanism.

### 12.4 Idempotency

The following operations MUST require idempotency keys:

- Merchant creation
- Product creation
- Cart creation
- Cart item mutation
- Checkout creation
- Fulfillment update
- Refund request

Servers MUST retain idempotency records for at least 24 hours.

---

## 13. Error Codes

| Error Code | HTTP Status | Description |
|------------|-------------|-------------|
| `COMMERCE_SCOPE_REQUIRED` | 403 | Required commerce scope missing |
| `MERCHANT_NOT_FOUND` | 404 | Merchant does not exist or is unavailable |
| `MERCHANT_SUSPENDED` | 403 | Merchant cannot perform commerce operations |
| `PRODUCT_NOT_FOUND` | 404 | Product does not exist or is unavailable |
| `SKU_OUT_OF_STOCK` | 409 | Requested quantity unavailable |
| `CART_NOT_FOUND` | 404 | Cart does not exist or requester is unauthorized |
| `CHECKOUT_EXPIRED` | 409 | Checkout session expired |
| `CHECKOUT_PAYMENT_FAILED` | 402 | Payment failed or was declined |
| `ORDER_NOT_FOUND` | 404 | Order does not exist or requester is unauthorized |
| `ORDER_INVALID_TRANSITION` | 409 | Requested order state transition is invalid |
| `REFUND_NOT_ALLOWED` | 403 | Refund is not permitted by policy or state |
| `IDEMPOTENCY_CONFLICT` | 409 | Same idempotency key used with different payload |

---

## 14. IANA Considerations

### 14.1 Matrix Event Type Registration

This extension requests registration or reservation of the `m.tween.commerce.*` Matrix event namespace for TMCP commerce events.

### 14.2 OAuth Scope Registration

This extension requests registration of the following TMCP scopes:

- `commerce:read`
- `commerce:cart`
- `commerce:checkout`
- `commerce:orders`
- `commerce:merchant`
- `commerce:admin`

### 14.3 Webhook Event Registration

This extension defines webhook event names under the `commerce.*` namespace.

---

## 15. References

### 15.1 Normative References

**[TMCP-001]** Ezeani, E., "Tween Mini-App Communication Protocol", TMCP-001, December 2025.

**[RFC2119]** Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119, March 1997.

**[RFC6749]** Hardt, D., "The OAuth 2.0 Authorization Framework", RFC 6749, October 2012.

**[RFC7519]** Jones, M., Bradley, J., and N. Sakimura, "JSON Web Token (JWT)", RFC 7519, May 2015.

**[Matrix-Spec]** The Matrix.org Foundation, "Matrix Specification v1.15", https://spec.matrix.org/v1.15/

**[JSON-RPC]** "JSON-RPC 2.0 Specification", https://www.jsonrpc.org/specification

### 15.2 Informative References

**[TMCP-002]** Ezeani, E., "TMCP Social Video Extension Protocol", TMCP-002, May 2026.

---

## 16. Appendix: Protocol Flow Examples

### 16.1 Product Purchase

```
Client -> TMCP Server: GET /api/v1/commerce/products/prod_123
Client -> TMCP Server: POST /api/v1/commerce/carts
Client -> TMCP Server: PUT /api/v1/commerce/carts/cart_abc/items/sku_123
Client -> TMCP Server: POST /api/v1/commerce/checkouts
TMCP Server -> Wallet Service: create payment request
Client -> TMCP Server: authorize payment through TMCP-001 flow
Wallet Service -> TMCP Server: payment.completed callback
TMCP Server -> Commerce Service: mark checkout completed and create order
TMCP Server -> Matrix: m.tween.commerce.order.created
TMCP Server -> Merchant Backend: commerce.order.created webhook
```

### 16.2 Social-Origin Purchase

```
Client -> TMCP Server: GET /api/v1/social/feed
Social feed item includes commerce_refs[type=product,id=prod_123]
Client -> TMCP Server: GET /api/v1/commerce/products/prod_123
Client -> TMCP Server: create cart and checkout with attribution source
TMCP Server -> Wallet Service: create payment request
TMCP Server -> Commerce Service: create order after payment completion
```
