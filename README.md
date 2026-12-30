# CaterPro — Server (Catering Service Management Platform API)

CaterPro is a complete **catering service management platform**. This repository is the **REST API server**: it powers package discovery, manager catalogues, booking workflows, pay-after-service SSLCommerz payments, reviews, wishlists, notifications, partner applications, admin analytics, a grounded Gemini AI catering assistant, image uploads, PDF quotations and email notifications.

> **Live server URL:** `https://YOUR-CATERPRO-SERVER-URL.onrender.com` — replace this placeholder with the deployed URL after deployment. (The frontend URL is configured separately through `CLIENT_URL`.)

The entire server implementation lives in **one file: `index.js`** (by design). Supporting files are only configuration, documentation and package metadata.

---

## Table of Contents

1. [Tech Stack](#tech-stack)
2. [Project Structure](#project-structure)
3. [Features](#features)
4. [Architecture](#architecture)
5. [API Reference](#api-reference)
6. [Booking, Payment & Review Rules](#booking-payment--review-rules)
7. [Environment Variables](#environment-variables)
8. [Local Development Setup](#local-development-setup)
9. [Admin & Manager Accounts](#admin--manager-accounts)
10. [Deployment Guide](#deployment-guide)
11. [Security Notes](#security-notes)
12. [Troubleshooting](#troubleshooting)

---

## Tech Stack

| Layer | Technology | Purpose |
|---|---|---|
| Runtime | **Node.js >= 20.19.0** (ES Modules) | Server runtime |
| Web framework | `express` 5 | REST API, middleware, routing |
| Database | `mongodb` native driver (MongoDB / MongoDB Atlas) | Persistence, indexes, aggregations |
| Authentication | `better-auth` + `@better-auth/mongo-adapter` | Email/password + optional Google OAuth, sessions, JWT plugin |
| Token verification | `jose` | Verifies BetterAuth-issued JWTs against the client's JWKS endpoint (`<CLIENT_URL>/api/auth/jwks`) |
| Validation | `zod` | Request body/query/params validation and sanitisation |
| Security | `helmet`, `cors`, `express-rate-limit` | Security headers, CORS allow-list, abuse protection |
| Payments | **SSLCommerz** (sandbox/live) via native `fetch` | Hosted checkout, server-side validation, IPN & browser callbacks |
| AI Assistant | **Google Gemini** REST API | Grounded catering recommendations from live package data |
| Image uploads | `multer` + `cloudinary` (with local disk fallback) | Package, business and profile images |
| Email | `nodemailer` (optional SMTP) | Booking/payment notification emails |
| PDF | `pdfkit` | Branded booking quotation PDFs |
| Config | `dotenv` | Loads `.env` locally |

---

## Project Structure

```text
catering-service-management-platform - server/
├─ index.js          # ENTIRE server: config, DB, auth, routes, payments, AI, uploads, PDF, email
├─ .env.example      # Documented placeholders for every environment variable
├─ .env              # Your local secrets (gitignored — NEVER commit)
├─ .gitignore
├─ package.json      # Scripts and dependencies
├─ package-lock.json
├─ uploads/          # Local image fallback storage (gitignored, created at runtime)
└─ README.md
```

---

## Features

### Public
- Home/API metadata endpoint and database-aware health check.
- Public package catalogue stored in MongoDB with **database-level** search (by package name), category filter (slug or id), price range, guest-count filter, price/name sorting and pagination with total count.
- Package detail with embedded menu items, gallery images, minimum guests, additional info, manager business info, rating summary and visible reviews.
- Featured packages endpoint (featured first, then latest published packages).
- Public category list with live package counts.
- Package reviews and platform-wide testimonials from genuine customers.
- Contact Us form (`POST /api/contact`) — public, stored for the admin with an in-app notification and optional email.
- Newsletter subscription (`POST /api/newsletter/subscribe`) for the footer — idempotent, admin-listable.
- Draft, unpublished, manager-deactivated and soft-deleted packages are never exposed publicly.
- Public AI assistant endpoint (`POST /api/ai/chat`).

### Customer (`role: "customer"`)
- Sign up / sign in via BetterAuth (email + password; Google when configured). Sign-ups are **always** `customer`.
- Dashboard overview: total bookings, pending, confirmed, completed, total paid, awaiting-payment summary, payment-status distributions and recent activity.
- Create booking requests for published packages. The server computes the total as `pricePerPerson × guestCount`.
- View booking list/detail, cancel a **Pending** booking with a reason, and download a PDF quotation once the booking is confirmed (accepted).
- Pay the **full** booking amount online **only after the manager marks the event `Completed`**.
- Payment history and status.
- Profile update (name, image, phone, address).
- Wishlist: save/remove published packages and list saved packages.
- Submit one review per Completed + Paid booking.
- Apply to become a catering partner (manager) and track application status.
- Report an issue on an owned booking.
- In-app notifications.

### Manager (`role: "manager"`, active manager profile required)
- Dashboard overview: packages, booking pipeline, completed events awaiting payment, revenue received, ratings and analytics.
- Full package management (create, list, view, update, delete) with **embedded menu items** (add/edit/remove individual items; at least one item always required).
- Accept or reject `Pending` bookings; rejection supports a reason.
- Strict event workflow: `Confirmed → Preparation → In Progress → Completed`.
- Cannot mark payments as Paid; payment statuses are controlled by the verified payment flow only.
- View payments and completed events awaiting customer payment.
- Business + personal profile update.
- Events list (upcoming / ongoing / completed) and calendar endpoint with date bounds.

### Admin (`role: "admin"`)
- Platform overview with aggregated statistics, revenue, recent activity, top packages, daily/monthly booking and transaction trends.
- Manager management: create manager accounts, list/search/filter, detail, edit business profile, activate/deactivate. Deactivation hides the manager's packages publicly and blocks manager APIs; reactivation restores them.
- Customer management: list/search customers, detail with booking/payment stats, and controlled role changes (`customer`, `manager`, `admin`) with safeguards (cannot change own role).
- All packages: list/search/filter (including deleted), view, edit, toggle visibility/publish state, soft-delete.
- Category CRUD with unique name/slug generation; cannot delete a category still used by packages.
- All bookings: list/search/filter by status, payment status, manager and event-date range; detail; cancel eligible non-paid bookings with a reason.
- Transactions: list/search/filter, detail and **refund** a `Paid` transaction (records `Refunded` on transaction + booking, sends notifications, blocks re-payment).
- Partner (manager) applications: list, approve (promotes applicant to manager and creates/activates profile) or reject with admin note.
- Booking issue reports: list/filter, resolve or dismiss with an admin note; notifies reporter and owning manager.
- Contact messages: list/filter (`New` / `Read` / `all`) with unread counts and mark-as-read.
- Newsletter subscribers: list with pagination.
- In-app notifications are written for key actions (booking submitted/accepted/rejected/cancelled, payment paid/failed/refunded, reviews, reports, application decisions, manager status, role changes).

### Platform extras
- **Grounded AI Assistant:** Gemini is given only the live public package catalogue on every request. Returned package IDs are validated against the live catalogue, de-duplicated and capped at 3; invalid/invented IDs are stripped. Clear `503` when unconfigured, `429` when busy, `502` on upstream failure.
- **Uploads:** authenticated image uploads (JPG, PNG, WEBP, GIF; max 5 MB). Cloudinary is used when configured, otherwise files are saved in `./uploads` and served at `/uploads/<file>`.
- **PDF quotation:** downloadable for accepted bookings; access limited to the booking's customer, its manager or an admin.
- **Email + notifications:** important events create an in-app notification; optional SMTP emails are queued without blocking API responses.
- **Optional Google login:** enabled only when both Google OAuth variables are configured.

---

## Architecture

### Request / response envelope

Every JSON API response uses one consistent shape.

Success:

```json
{
  "success": true,
  "data": {},
  "meta": { "pagination": { "page": 1, "limit": 12, "total": 42, "totalPages": 4 } }
}
```

Error:

```json
{
  "success": false,
  "message": "Human-readable explanation.",
  "requestId": "req-…",
  "errors": { "field": ["Validation message"] }
}
```

- `errors` is included only for validation failures.
- Every request gets an `X-Request-Id` response header (echoed back if the client sends a valid `X-Request-Id`).
- IDs returned to clients are strings. Mongo `_id` internals are never exposed.
- List endpoints return pagination under `meta.pagination` (`page`, `limit`, `total`, `totalPages`, `hasNextPage`, `hasPrevPage`).
- Validation failures return `400`; malformed/expired tokens `401`; wrong role/inactive manager `403`; missing resources `404`; conflicts (duplicates, invalid state transitions, already paid/cancelled) `409`; rate limit `429`; missing optional integration `503`; unexpected errors `500` (generic message in production).

### Single-file layout in `index.js`

1. Configuration & validation (secrets only from environment variables)
2. MongoDB connection + collections + indexes
3. Constants, `ApiError`, validation schemas, serializers
4. Security, CORS, rate limiting, BetterAuth handler
5. Public routes (categories, packages, reviews, testimonials, AI, uploads)
6. Auth/RBAC middleware + helpers
7. Booking creation, reviews, reports, PDF quotation
8. Customer routes
9. Payment initiation, SSLCommerz callbacks & IPN, transaction helpers
10. Manager routes
11. Admin routes & aggregation pipelines
12. Seeds (default categories, first admin) and startup/shutdown

### Database collections

| Collection | Contents |
|---|---|
| `user`, `session`, `account`, `verification`, `jwks` | BetterAuth-managed collections |
| `managers` | Manager business profile linked to `user._id` (`status: active/inactive`) |
| `categories` | Default seeded categories + admin categories |
| `packages` | Catering packages with embedded `menuItems`, publish/feature/soft-delete flags |
| `bookings` | Booking requests, server-computed totals, status history, immutable `packageSnapshot` |
| `transactions` | Payment attempts with unique `transactionId`, gateway refs, refund info |
| `reviews` | One review per eligible booking, linked to package/manager/customer |
| `wishlists` | Saved package IDs per customer |
| `notifications` | In-app notifications per user |
| `managerApplications` | Partner applications from customers |
| `bookingReports` | Issue reports raised on bookings |
| `contactMessages` | Contact Us submissions (`New` / `Read`) |
| `newsletterSubscribers` | Footer newsletter emails (unique per subscriber) |

Seed data created automatically on first startup:
- Five default categories: Wedding Catering, Birthday Catering, Corporate Catering, Outdoor Catering, Family Event Catering.
- One admin account if `ADMIN_EMAIL` + `ADMIN_PASSWORD` are provided and no account with that email already exists.

Indexes are created automatically (unique emails, unique category slug, unique transaction ID, partial unique lock on active transactions per booking, plus lookup indexes for listings and dashboards).

### Authentication & authorization flow

1. **BetterAuth** is mounted at `/api/auth/*`:
   - `POST /api/auth/sign-up/email` — create customer account (strong password enforced; any supplied role is ignored).
   - `POST /api/auth/sign-in/email` — sets BetterAuth session cookies.
   - `GET /api/auth/get-session`, `POST /api/auth/sign-out`, and other standard BetterAuth endpoints.
   - `POST /api/auth/sign-in/social` with Google works only when `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` are configured.
2. **JWT plugin** exposes:
   - `GET /api/auth/token` — returns `{ token }` for the current session cookie.
   - `GET /api/auth/jwks` — public keys used to verify JWT signatures.
3. Protected API calls send `Authorization: Bearer <token>`.
4. The server verifies the JWT with `jose` against the BetterAuth JWKS hosted by the Next.js client (`<CLIENT_URL>/api/auth/jwks`; issuer & audience = `CLIENT_URL`), then **reloads the user and role from MongoDB** on every request. Role changes take effect immediately, even if an old JWT contains an older role claim.
5. Manager routes additionally require an **active** manager profile. `manager`-role users with an inactive profile receive `403`.
6. Passwords must be 8–128 characters and include at least one uppercase letter, one lowercase letter and one number (enforced at sign-up, manager creation and admin seed).

Role matrix (server-side enforced):

| Area | Public | Customer | Manager | Admin |
|---|---:|---:|---:|---:|
| Catalogue, categories, reviews, testimonials, AI | ✅ | ✅ | ✅ | ✅ |
| Create booking, wishlist, reviews, reports, partner application | — | ✅ | — | — |
| Payments initiate | — | ✅ | — | — |
| Manager profile, packages, workflow, calendar, payments view | — | — | ✅ | — |
| Platform management, categories, users, refunds, reports, partner approvals | — | — | — | ✅ |

### MongoDB aggregations

Dashboard endpoints are backed by aggregation pipelines over `bookings`, `transactions`, `packages`, `reviews` and `users`: customer/manager/admin overview stats, payment status breakdowns, monthly revenue and booking trends, top packages, manager-level performance, category counts, ratings and admin transaction summaries. List endpoints use database-level filters, sort, skip and limit rather than in-memory filtering.

---

## API Reference

Base prefix: `/api`. Authenticated endpoints require `Authorization: Bearer <JWT>`. Pagination defaults vary per endpoint; `limit` caps at 50 (admin categories at 100). `page` and `limit` are validated integers.

### System & authentication

| Method | Path | Access | Description |
|---|---|---|---|
| `GET` | `/` | Public | API name, version, documentation pointer |
| `GET` | `/api/health` | Public | Health check with MongoDB ping |
| `ALL` | `/api/auth/*` | Public/session | BetterAuth routes (email/password, Google when configured, sessions, token, JWKS) |

### Public catalogue & utility

| Method | Path | Access | Description |
|---|---|---|---|
| `GET` | `/api/categories` | Public | Active categories with live package counts |
| `GET` | `/api/packages` | Public | Published, non-deleted packages from active managers. Query: `search`, `category` (slug or id), `minPrice`, `maxPrice`, `guests`, `sort` (`newest`, `price_asc`, `price_desc`, `name_asc`), `page`, `limit` |
| `GET` | `/api/packages/featured` | Public | Featured packages first, then latest; `limit` |
| `GET` | `/api/packages/:id` | Public | Package detail with menu items, images, manager, rating and visible reviews |
| `GET` | `/api/packages/:id/reviews` | Public | Paginated public reviews for the package |
| `GET` | `/api/testimonials` | Public | Latest positive reviews/testimonials; `limit` |
| `POST` | `/api/ai/chat` | Public (rate-limited) | Grounded Gemini assistant; body `{ message, history?, eventType?, guestCount?, budget?, preferences? }` |
| `POST` | `/api/contact` | Public (rate-limited) | Contact Us message `{ name, email, subject?, message }`; stored for the admin, notifies admins |
| `POST` | `/api/newsletter/subscribe` | Public (rate-limited) | `{ email }`; idempotent footer newsletter subscription |
| `GET` | `/uploads/:file` | Public | Locally stored uploaded images (when Cloudinary is not configured) |

### Shared authenticated endpoints

| Method | Path | Access | Description |
|---|---|---|---|
| `GET` | `/api/me` | Any active account | User, manager profile (if any), unread notification count, UI permissions |
| `PATCH` | `/api/profile` | Any active account | Update own `name`, `image`, `phone`, `address` (cannot change email/role) |
| `GET` | `/api/notifications` | Any active account | Own notifications; `unreadOnly=true`, `limit` |
| `PATCH` | `/api/notifications/:id/read` | Owner | Mark one notification read |
| `PATCH` | `/api/notifications/read-all` | Any active account | Mark all own notifications read |
| `POST` | `/api/uploads/image` | Any active account | Multipart field `image`; JPG/PNG/WEBP/GIF up to 5 MB; returns `{ url, publicId, provider }` |
| `GET` | `/api/bookings/:id/quotation` | Booking customer, owning manager or admin | PDF quotation (only after booking is confirmed/accepted) |
| `POST` | `/api/bookings/:id/review` | Owning customer | Review a `Completed` + `Paid` booking; `{ rating: 1-5, comment }`; once per booking |
| `POST` | `/api/bookings/:id/report` | Owning customer or owning manager | Report an issue; `{ reason, details }`; one per customer/manager per booking |
| `POST` | `/api/partner-applications` | Customer | Apply to become a catering partner |
| `GET` | `/api/partner-applications/me` | Any active account | Latest own application (or `null`) |
| `POST` | `/api/payments/initiate` | Owning customer | Start payment for a `Completed` booking; `{ bookingId }`; returns gateway redirect URL + transaction ID |
| `POST` | `/api/payments/callback/success` | SSLCommerz browser POST | Verifies payment, updates records, redirects to frontend success/fail page |
| `POST` | `/api/payments/callback/fail` | SSLCommerz browser POST | Marks transaction failed, redirects to frontend failure page |
| `POST` | `/api/payments/callback/cancel` | SSLCommerz browser POST | Marks transaction cancelled, redirects to frontend cancel page |
| `POST` | `/api/payments/ipn` | SSLCommerz IPN (server-to-server) | Verifies and processes payment result; idempotent |

### Customer endpoints (`role: customer`)

| Method | Path | Description |
|---|---|---|
| `POST` | `/api/bookings` | Create booking request `{ packageId, eventDate, eventTime?, eventType, guestCount, venueAddress, specialInstructions? }`; total computed server-side |
| `GET` | `/api/customer/overview` | Overview stats, distributions and recent activity |
| `GET` | `/api/customer/bookings` | Own bookings; `search`, `status`, `paymentStatus`, `sort`, `page`, `limit` |
| `GET` | `/api/customer/bookings/:id` | Own booking detail with transactions and action flags (`canCancel`, `canPay`, `canReview`) |
| `PATCH` | `/api/customer/bookings/:id/cancel` | Cancel own **Pending** booking; `{ reason }` |
| `GET` | `/api/customer/payments` | Own transaction history; `status`, `search`, `sort`, `page`, `limit` |
| `GET` | `/api/wishlist` | Saved published packages |
| `POST` | `/api/wishlist/:packageId` | Save a published package |
| `DELETE` | `/api/wishlist/:packageId` | Remove a saved package |

### Manager endpoints (`role: manager`, active profile required)

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/manager/profile` | Business + personal profile |
| `PATCH` | `/api/manager/profile` | Update business profile (`businessName`, `description`, `contactNumber`, `address`, `businessImage`) and/or personal fields (`name`, `image`, `phone`, `address`) |
| `GET` | `/api/manager/overview` | Manager dashboard stats and analytics |
| `GET` | `/api/manager/packages` | Own packages; `search`, `category`, `isPublished`, `sort`, `page`, `limit` |
| `POST` | `/api/manager/packages` | Create package with embedded `menuItems` |
| `GET` | `/api/manager/packages/:id` | Own package detail |
| `PATCH` | `/api/manager/packages/:id` | Update own package (partial) |
| `DELETE` | `/api/manager/packages/:id` | Soft-delete own package |
| `POST` | `/api/manager/packages/:id/items` | Add embedded menu item `{ name, category, description }` |
| `PATCH` | `/api/manager/packages/:id/items/:itemId` | Edit embedded menu item |
| `DELETE` | `/api/manager/packages/:id/items/:itemId` | Remove embedded menu item (cannot remove the last one) |
| `GET` | `/api/manager/bookings` | Bookings for own packages; `search`, `status`, `paymentStatus`, `sort`, `page`, `limit` |
| `GET` | `/api/manager/bookings/:id` | Own booking detail |
| `PATCH` | `/api/manager/bookings/:id/accept` | Accept a `Pending` booking → `Confirmed` |
| `PATCH` | `/api/manager/bookings/:id/reject` | Reject a `Pending` booking with optional `{ reason }` |
| `PATCH` | `/api/manager/bookings/:id/status` | Advance status strictly: `Preparation`, `In Progress`, `Completed` |
| `GET` | `/api/manager/events` | Events grouped/filterable by phase (`upcoming`, `ongoing`, `completed`, `all`), `search`, `sort`, `page`, `limit` |
| `GET` | `/api/manager/calendar` | Calendar entries; optional `from` / `to` date bounds |
| `GET` | `/api/manager/payments` | Payments received for own packages |
| `GET` | `/api/manager/payments/awaiting` | Completed events where the customer has not paid yet |
| `GET` | `/api/manager/payments/:transactionId` | Own transaction detail |

### Admin endpoints (`role: admin`)

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/admin/overview` | Platform-wide stats, revenue, trends, top packages, pending items |
| `GET` | `/api/admin/managers` | Managers; `search`, `status` (`active`, `inactive`, `all`), `page`, `limit` |
| `POST` | `/api/admin/managers` | Create a manager account + active profile `{ name, email, password, businessName, ... }` |
| `GET` | `/api/admin/managers/:userId` | Manager detail with stats, packages, recent bookings |
| `PATCH` | `/api/admin/managers/:userId` | Edit manager business profile |
| `PATCH` | `/api/admin/managers/:userId/status` | `{ status: "active" | "inactive" }` — activate/deactivate manager |
| `GET` | `/api/admin/customers` | Customers; `search`, `page`, `limit` |
| `GET` | `/api/admin/customers/:userId` | Customer detail with booking/payment stats and recent bookings |
| `PATCH` | `/api/admin/customers/:userId/role` | Change role `{ role: "customer" | "manager" | "admin" }` (cannot change own role) |
| `GET` | `/api/admin/packages` | All packages; `search`, `category`, `managerId`, `isPublished`, `includeDeleted`, `sort`, `page`, `limit` |
| `GET` | `/api/admin/packages/:id` | Package detail incl. stats (soft-deleted packages remain inspectable for audit) |
| `PATCH` | `/api/admin/packages/:id` | Edit any package |
| `PATCH` | `/api/admin/packages/:id/visibility` | `{ isPublished: boolean }` |
| `DELETE` | `/api/admin/packages/:id` | Soft-delete any package |
| `GET` | `/api/admin/categories` | Categories; `search`, `page`, `limit` |
| `POST` | `/api/admin/categories` | Create category; unique slug auto-generated |
| `PATCH` | `/api/admin/categories/:id` | Update category |
| `DELETE` | `/api/admin/categories/:id` | Delete category (blocked with `409` if packages still use it) |
| `GET` | `/api/admin/bookings` | All bookings; `search`, `status`, `paymentStatus`, `managerId`, `eventDateFrom`, `eventDateTo`, `sort`, `page`, `limit` |
| `GET` | `/api/admin/bookings/:id` | Booking detail with transactions and reports |
| `PATCH` | `/api/admin/bookings/:id/cancel` | Cancel an active, non-`Paid` booking with `{ reason }` |
| `GET` | `/api/admin/transactions` | All transactions; `status`, `search`, `managerId`, `customerId`, `from`, `to`, `sort`, `page`, `limit` |
| `GET` | `/api/admin/transactions/:transactionId` | Transaction detail |
| `POST` | `/api/admin/transactions/:transactionId/refund` | Refund a `Paid` transaction; `{ reason, gatewayReference? }` |
| `GET` | `/api/admin/manager-applications` | Partner applications; `status` (`Pending`, `Approved`, `Rejected`, `all`), `search`, `page`, `limit` |
| `PATCH` | `/api/admin/manager-applications/:id/approve` | Approve application; promotes applicant to manager, creates/activates profile, `{ adminNote? }` |
| `PATCH` | `/api/admin/manager-applications/:id/reject` | Reject application, `{ adminNote? }` |
| `GET` | `/api/admin/reports` | Booking issue reports; `status`, `search`, `page`, `limit` |
| `PATCH` | `/api/admin/reports/:id` | Update report `{ status: "Resolved" | "Dismissed", adminNote }` |
| `GET` | `/api/admin/contact-messages` | Contact Us messages; `status` (`New`, `Read`, `all`), `page`, `limit`; `meta.counts` has unread totals |
| `PATCH` | `/api/admin/contact-messages/:id` | Mark a message `{ status: "New" | "Read" }` |
| `GET` | `/api/admin/newsletter` | Newsletter subscribers; `page`, `limit` |

Sorting values:
- Packages: `newest`, `price_asc`, `price_desc`, `name_asc`
- Bookings: `newest`, `oldest`, `event_date_asc`, `event_date_desc`, `amount_desc`
- Transactions: `newest`, `oldest`, `amount_desc`, `amount_asc`

---

## Booking, Payment & Review Rules

### Booking lifecycle

```text
Pending ──(manager accepts)──▶ Confirmed ──▶ Preparation ──▶ In Progress ──▶ Completed
   │
   ├──(manager rejects, optional reason)──▶ Rejected
   ├──(customer cancels with reason)──────▶ Cancelled
   └──(admin cancels with reason)─────────▶ Cancelled
```

- Customers can cancel only while the booking is `Pending`.
- Managers can accept or reject only a `Pending` booking for their own package.
- Event status changes are strictly sequential: `Confirmed → Preparation → In Progress → Completed`. Skipping steps is rejected.
- Admin cancellation is allowed only for active, non-`Paid` bookings and requires a reason. Cancelling also voids pending payment attempts.
- **Accepting a booking never requires or triggers payment.**
- Booking dates must be valid and no earlier than today (UTC), not more than 5 years ahead.
- `guestCount` must be at least the package's `minGuests`.
- Each booking stores an immutable `packageSnapshot` and manager business name at request time, plus a booking code like `CAT-YYYYMMDD-XXXXXX`.
- **Server-computed total:** `totalAmount = pricePerPerson × guestCount`. Any client-supplied totals, statuses, payment fields, customer IDs or manager IDs are ignored.

### Pay-after-service payment

- Online payment is allowed only when the booking is **`Completed`** and its payment status is not `Paid` or `Refunded`.
- The customer pays the **full** server-computed amount. There are no advance, partial or negotiated payments.
- The initiate endpoint creates/reuses a `Pending` transaction and calls SSLCommerz to obtain a hosted checkout URL. Pending gateway sessions are reused for `PAYMENT_SESSION_MINUTES` (default 30).
- **Duplicate prevention:** a partial unique database index on `activeKey` (set to the booking id while a transaction is `Pending` or `Paid`) plus conditional atomic updates ensure one active payment per booking and idempotent callbacks/IPN.
- SSLCommerz browser callbacks and the IPN are **never trusted directly**. The server calls SSLCommerz's validation API and verifies:
  - transaction ID matches the stored transaction,
  - validation status is successful/valid,
  - amount equals the server-expected amount,
  - currency is BDT.
- Only a verified server-side result marks a transaction `Paid` and atomically updates the booking (`paymentStatus: "Paid"`, `paidAt`). Forged callbacks are rejected.
- Failed/cancelled verification marks the transaction `Failed`/`Cancelled`, releases the active payment lock, marks the booking's payment status `Failed`, and allows the customer to retry.
- Managers cannot mark payments as Paid (payment fields in manager status updates are ignored/rejected).
- Admins can refund a `Paid` transaction with a reason and optional gateway reference. The transaction and booking become `Refunded`; the booking cannot be paid online again.

Statuses:
- Booking status: `Pending`, `Confirmed`, `Preparation`, `In Progress`, `Completed`, `Rejected`, `Cancelled`
- Booking payment status: `Unpaid`, `Pending`, `Paid`, `Failed`, `Refunded`
- Transaction status: `Pending`, `Paid`, `Failed`, `Cancelled`, `Refunded`

### Reviews

- A customer can review a booking only when it is `Completed` and `Paid`.
- Exactly one review per booking; rating is an integer from 1 to 5 and a short comment is required.
- Public package ratings/review counts and testimonials are computed from visible reviews. Reviews are hidden if the package is unpublished/deleted or its manager is inactive.

### Partner applications

- Customers apply with business details; duplicates while `Pending` are blocked.
- Admin approval promotes the applicant to `manager`, creates/activates their manager profile, and sends a notification. Admin rejection keeps them as a customer. Applied roles can never be self-assigned.
- Demoting a manager to another role deactivates the manager profile and unpublishes their packages while preserving history. Re-promoting to manager re-activates the profile.

### AI assistant

- `POST /api/ai/chat` is public and validates `message` (2–1500 chars), optional `history` (max 12 turns), `eventType`, `guestCount`, `budget`, `preferences`.
- On each request the server loads published packages of active managers from MongoDB and embeds that catalogue in the system prompt.
- Gemini must return JSON `{ "reply": string, "recommendedPackageIds": string[] }`. Returned IDs are checked against the live catalogue, duplicates and invalid IDs removed, and at most 3 recommendations returned (with live prices, menu items, manager and estimated total for the requested guest count).
- No `GEMINI_API_KEY` → `503` with a clear message. Gemini rate limit → `429`. Upstream error/invalid response → `502`. Upstream error bodies and keys are never forwarded to clients.

---

## Environment Variables

Copy `.env.example` to `.env` and fill in values. **Never commit `.env`.** In production, configure these in your hosting provider's environment/secret manager.

| Variable | Required | Description |
|---|---|---|
| `NODE_ENV` | No | `development` (default) or `production`. Production hides internal error details and tightens CORS/cookies. |
| `PORT` | No | HTTP port (default `5000`). |
| `TRUST_PROXY_HOPS` | No | Express `trust proxy` hops (default `1` behind Render/Railway/Nginx). |
| `DISABLE_RATE_LIMIT` | No | `true` disables rate limiters (only for local load testing). |
| `MONGODB_URI` | **Yes** | MongoDB / Atlas connection string, e.g. `mongodb+srv://user:pass@cluster.mongodb.net/caterpro`. |
| `MONGODB_DB_NAME` | No | Overrides the database name in the URI. |
| `MONGODB_DNS_SERVERS` | No | Comma-separated DNS resolvers (e.g. `8.8.8.8,1.1.1.1`) used for `mongodb+srv://` SRV/TXT lookups when the OS resolver refuses them. |
| `BETTER_AUTH_SECRET` | **Yes** | Random secret, at least 32 characters. Generate with `node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"`. |
| `BETTER_AUTH_URL` | **Yes (prod)** | Public origin of this API server, no trailing slash, e.g. `https://caterpro-api.onrender.com`. Local fallback `http://localhost:<PORT>`. JWT verification itself uses `CLIENT_URL` (where the Next.js client hosts BetterAuth). |
| `SERVER_URL` | Recommended | Public URL used in upload links, payment callbacks and emails; defaults to `BETTER_AUTH_URL`. |
| `JWT_EXPIRATION` | No | Bearer token lifetime (default `15m`; BetterAuth session lifetime is 7 days). |
| `CLIENT_URL` | **Yes (prod)** | Primary frontend origin used for CORS, OAuth redirects, email links and payment result pages. Local dev fallback `http://localhost:3000`. |
| `CLIENT_URLS` | No | Comma-separated extra allowed frontend origins (staging, previews). |
| `ADMIN_NAME` | No | Name for the seeded admin (default `CaterPro Admin`). |
| `ADMIN_EMAIL` | Recommended | Email for the first admin account. Seed only runs if no account with this email exists. |
| `ADMIN_PASSWORD` | Recommended | Password for the seeded admin; must be 8–128 chars with upper/lower/number. |
| `GOOGLE_CLIENT_ID` | Optional | Google OAuth client ID. Google login is enabled only when both ID and secret are set. |
| `GOOGLE_CLIENT_SECRET` | Optional | Google OAuth client secret. |
| `SSLCOMMERZ_STORE_ID` | Optional | SSLCommerz store ID. Unset → online payment initiation returns `503`. |
| `SSLCOMMERZ_STORE_PASSWORD` | Optional | SSLCommerz store password. |
| `SSLCOMMERZ_IS_SANDBOX` | No | `true` (default) uses sandbox; `false` uses live gateway. |
| `SSLCOMMERZ_BASE_URL` | Advanced only | Overrides SSLCommerz gateway base URL; intended for automated testing/mock gateway. Leave unset in deployments. |
| `PAYMENT_SESSION_MINUTES` | No | How long a pending gateway session is reused (default `30`, min 5). |
| `PAYMENT_SUCCESS_REDIRECT_URL` | No | Frontend result page for successful payment (default `<CLIENT_URL>/payment/success`). |
| `PAYMENT_FAIL_REDIRECT_URL` | No | Frontend result page for failed payment (default `<CLIENT_URL>/payment/failed`). |
| `PAYMENT_CANCEL_REDIRECT_URL` | No | Frontend result page for cancelled payment (default `<CLIENT_URL>/payment/cancel`). |
| `GEMINI_API_KEY` | Optional | Google AI Studio API key. Unset → `/api/ai/chat` returns a clear `503`. |
| `GEMINI_MODEL` | No | Gemini model name (default `gemini-3.5-flash-lite`). |
| `GEMINI_API_BASE_URL` | Advanced only | Overrides the Gemini API base URL (testing/mock). Leave unset for Google's official endpoint. |
| `CLOUDINARY_CLOUD_NAME` | Optional | Cloudinary cloud name. All three Cloudinary values are needed to enable Cloudinary; otherwise uploads use local disk. |
| `CLOUDINARY_API_KEY` | Optional | Cloudinary API key. |
| `CLOUDINARY_API_SECRET` | Optional | Cloudinary API secret. |
| `SMTP_HOST` | Optional | SMTP host. If unset, outgoing email is disabled; in-app notifications still work. |
| `SMTP_PORT` | No | SMTP port (default `587`). |
| `SMTP_SECURE` | No | `true` for implicit TLS (port 465); default `false`. |
| `SMTP_USER` | Optional | SMTP username. |
| `SMTP_PASS` | Optional | SMTP password. |
| `MAIL_FROM` | No | From header, e.g. `CaterPro <no-reply@yourdomain.com>`. |

Secrets that must be unique and private per environment: `BETTER_AUTH_SECRET`, `MONGODB_URI` (credentials), `ADMIN_PASSWORD`, Google client secret, SSLCommerz store password, Gemini API key, Cloudinary API secret, SMTP password.

---

## Local Development Setup

### Prerequisites

- Node.js **>= 20.19.0** and npm
- A running MongoDB instance (local MongoDB or a free MongoDB Atlas cluster)
- Optional: SSLCommerz sandbox account, Gemini API key, Cloudinary account, SMTP credentials, Google OAuth client

### Steps

```bash
# 1. Install dependencies
npm install

# 2. Create your environment file
#    A local .env is already generated in this workspace for convenience.
#    For a fresh clone, copy the documented template:
cp .env.example .env        # Windows PowerShell: Copy-Item .env.example .env

# 3. Edit .env — at minimum set MONGODB_URI, BETTER_AUTH_SECRET and ADMIN_* values.

# 4. Start MongoDB locally (or use Atlas) and run the API
npm run dev                 # node --watch index.js
# or
npm start                   # node index.js
```

On startup the server:
- validates required configuration,
- connects to MongoDB and ensures indexes,
- seeds the five default categories,
- seeds the admin account when configured,
- logs which integrations are enabled (payment gateway, AI, uploads, email),
- listens on `http://localhost:5000`.

### Quick smoke test

```bash
# Health check
curl http://localhost:5000/api/health

# Public catalogue
curl "http://localhost:5000/api/packages?search=wedding&sort=price_asc&page=1&limit=12"

# Sign in as the local admin and obtain a JWT (cookie is required for /api/auth/token)
curl -i -c cookies.txt -X POST http://localhost:5000/api/auth/sign-in/email \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@caterpro.com","password":"Admin@12345"}'
curl -b cookies.txt http://localhost:5000/api/auth/token

# Use the returned token on protected endpoints
curl http://localhost:5000/api/admin/overview -H "Authorization: Bearer <TOKEN>"
```

### Local `.env` and credentials

This workspace includes a gitignored `.env` pre-filled with **local development values only**:
- `BETTER_AUTH_SECRET`: randomly generated for local use (do not reuse in production)
- `ADMIN_EMAIL=admin@caterpro.com`
- `ADMIN_PASSWORD=Admin@12345` (change before any shared/production deployment)
- Third-party integrations (Google, SSLCommerz, Gemini, Cloudinary, SMTP) are intentionally left **blank** until you add your own keys. Without SSLCommerz, online payment initiation returns `503`; without Gemini, AI chat returns `503`; without Cloudinary, uploads use local disk.

---

## Admin & Manager Accounts

### First admin

- **Local development:** sign in with `admin@caterpro.com` / `Admin@12345` (from your local `.env`; shown here only for local setup).
- **Production:** before first deploy, set `ADMIN_EMAIL` and `ADMIN_PASSWORD` to your own unique values (strong password required). On first startup the server creates that account and removes the temporary signup session.
- The seed **never auto-promotes** an existing customer account with the same email and never resets an existing admin's password. If the email exists as a non-admin, the seed logs a warning; promote it from an admin account instead.
- To rotate the admin password, change it through your auth flow or create a new admin account; changing `ADMIN_PASSWORD` in env does not update an already-seeded account.

### Creating managers

Only an admin can create or authorize managers. There are two intended paths:
1. **Direct creation:** `POST /api/admin/managers` with `name`, `email`, `password` (strong) and business details. This creates a BetterAuth user with role `manager` + an active `managers` profile and removes any stray signup session.
2. **Partner application:** a customer applies via the UI (`POST /api/partner-applications`), then an admin approves it (`PATCH /api/admin/manager-applications/:id/approve`), which promotes the existing customer to `manager` and creates/activates their profile.

Public sign-up (`/api/auth/sign-up/email`, Google, etc.) always creates **customers**. No API allows a user to self-assign `admin` or `manager`.

### Role changes and safeguards

- `PATCH /api/admin/customers/:userId/role` can promote/demote between `customer`, `manager` and `admin`.
- Admins cannot change their own role (prevents accidental lockout).
- Demoting a manager to customer/admin sets their manager profile `inactive`, unpublishes their packages and removes their sessions. Packages remain in the database for audit and can be restored by an admin.
- Deactivating a manager via `/api/admin/managers/:userId/status` blocks their manager APIs and hides their packages from public listings; reactivation restores access and visibility.

---

## Deployment Guide

The server is a standard Node.js web service and can be deployed on Render, Railway, Fly.io, Heroku, a VPS or any Node 20.19+ host. MongoDB should be hosted on **MongoDB Atlas** (or another managed MongoDB).

### 1. Database (MongoDB Atlas)

1. Create a cluster and a database user with read/write access.
2. Under Network Access, allow your hosting provider's outbound IPs (or `0.0.0.0/0` only if your provider requires it — prefer restricted access).
3. Copy the connection string into `MONGODB_URI` (include a database name, e.g. `/caterpro`).

### 2. Server host (Render / Railway / VPS)

- Build command: `npm ci` (or `npm install`; there is no compile step)
- Start command: `npm start` (`node index.js`)
- Health check path: `/api/health`
- Node version: `>=20.19.0` (set via `engines` or the host's Node version setting)
- Set all production environment variables in the host's dashboard (never upload `.env`).

Required production values:
```text
NODE_ENV=production
PORT=<host-provided or 5000>
MONGODB_URI=mongodb+srv://...
BETTER_AUTH_SECRET=<random 48+ byte hex/base64 secret>
BETTER_AUTH_URL=https://<your-api-domain>
SERVER_URL=https://<your-api-domain>
CLIENT_URL=https://<your-frontend-domain>
CLIENT_URLS=https://<optional-extra-frontend>
ADMIN_EMAIL=<your admin email>
ADMIN_PASSWORD=<strong admin password>
TRUST_PROXY_HOPS=1
```

- Use **HTTPS** in production. When `BETTER_AUTH_URL` starts with `https://`, session cookies are set with `Secure` + `SameSite=None` so the separate frontend origin can authenticate; host the API behind HTTPS.
- Do not leave `DISABLE_RATE_LIMIT=true` in production.
- Set `CLIENT_URL` to the exact frontend origin(s); CORS blocks unknown origins.

### 3. Frontend integration

- API base URL: `https://<your-api-domain>/api`
- The Next.js client hosts BetterAuth at `https://<your-frontend-domain>/api/auth/*` and publishes its JWKS at `/api/auth/jwks`.
- Frontend flow:
  1. `POST /api/auth/sign-in/email` (with credentials/cookies enabled) or Google social sign-in on the Next.js origin.
  2. `GET /api/auth/token` with the session cookie to obtain a JWT.
  3. Send `Authorization: Bearer <JWT>` on every API call; refresh by requesting a new token before it expires.
- Configure the frontend's API URL (`NEXT_PUBLIC_API_URL`) to your deployed server URL, and this server's `CLIENT_URL` to the deployed Next.js origin. (The placeholder live URL near the top of this README should be updated after deploy.)

### 4. Google OAuth (optional)

- In Google Cloud Console → APIs & Services → Credentials, create an OAuth 2.0 Client ID (Web application).
- Authorized JavaScript origin: your frontend origin, e.g. `https://<your-frontend-domain>`.
- Authorized redirect URI: `<CLIENT_URL>/api/auth/callback/google`, e.g. `https://<your-frontend-domain>/api/auth/callback/google` (and `http://localhost:3000/api/auth/callback/google` for local development).
- Set `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`. With either missing, Google login stays disabled.

### 5. SSLCommerz (payments)

- Register for a sandbox store at https://developer.sslcommerz.com/registration/ for testing; production credentials come from https://merchant.sslcommerz.com/registration/.
- Set `SSLCOMMERZ_STORE_ID`, `SSLCOMMERZ_STORE_PASSWORD`, and `SSLCOMMERZ_IS_SANDBOX` (`true` for sandbox, `false` for live).
- The server automatically sends SSLCommerz success/fail/cancel and IPN URLs pointing at:
  - `<SERVER_URL>/api/payments/callback/success`
  - `<SERVER_URL>/api/payments/callback/fail`
  - `<SERVER_URL>/api/payments/callback/cancel`
  - `<SERVER_URL>/api/payments/ipn`
- Ensure `SERVER_URL` is publicly reachable over HTTPS so SSLCommerz can deliver callbacks and IPNs.
- Browser result pages redirect to `PAYMENT_SUCCESS_REDIRECT_URL` / `PAYMENT_FAIL_REDIRECT_URL` / `PAYMENT_CANCEL_REDIRECT_URL` (defaults under `CLIENT_URL`).
- Do **not** set `SSLCOMMERZ_BASE_URL` in real deployments.
- Refunds: admin refund endpoint records the refund in CaterPro (`Refunded` + reference). If you need automatic gateway-side refunds, process them in the SSLCommerz merchant panel using the stored `gatewayReference`/transaction IDs, or extend the refund route.

### 6. Gemini AI (optional)

- Create an API key at https://aistudio.google.com/apikey.
- Set `GEMINI_API_KEY` and optionally `GEMINI_MODEL` (default `gemini-3.5-flash-lite`).
- Leave `GEMINI_API_BASE_URL` unset in production.
- Without a key the rest of the API works; `/api/ai/chat` returns `503`.

### 7. Cloudinary uploads (recommended for production)

- Set `CLOUDINARY_CLOUD_NAME`, `CLOUDINARY_API_KEY`, `CLOUDINARY_API_SECRET`.
- Without Cloudinary, files are stored in `./uploads`. Most PaaS filesystems are ephemeral and are wiped on redeploy/restart, so configure Cloudinary or attach a persistent disk to `./uploads` in production.

### 8. SMTP email (optional)

- Set `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASS`, `MAIL_FROM` (for example with Gmail app password, SendGrid, Mailgun, Resend SMTP or Brevo).
- Email sending is best-effort and non-blocking; failures are logged and never break API responses. In-app notifications always work.

### 9. Reverse proxy notes

- Behind Render/Railway/Nginx, `TRUST_PROXY_HOPS=1` (default) lets Express read the client IP/protocol from `X-Forwarded-*` headers correctly.
- Do not expose MongoDB directly to the internet without authentication.

---

## Security Notes

- All secrets come from environment variables; `.env` is gitignored and no real keys are in source control or `.env.example`.
- Passwords are hashed by BetterAuth; plaintext passwords are never stored or returned.
- Self-registration always creates a `customer`; role fields are not client-writable (`input: false` + database hook + server-side checks).
- Every protected request re-reads the user's current role and manager status from the database.
- Token verification uses BetterAuth's JWKS endpoint with issuer/audience checks; expired/tampered tokens and wrong-issuer tokens are rejected.
- Input validation with Zod for bodies, query params and route params; MongoDB regex inputs are escaped to prevent regex injection; ObjectIds are validated before use.
- Query/status fields are allow-listed; server computes all prices, totals, payment statuses and role changes.
- Payment results only change state after server-to-server SSLCommerz validation and amount/currency checks; unique locks prevent double payment.
- `helmet` security headers, restricted CORS allow-list, request body size limits (1 MB JSON), upload limits (5 MB, image MIME types), and dedicated rate limiters on auth, forms, payment initiation, AI, gateway callbacks/IPN and global API routes.
- Central error handler hides stack traces/internal messages in production; upstream provider errors are logged server-side and not leaked to clients.
- Uploaded files are served read-only from `/uploads`; Cloudinary uploads are delivered from Cloudinary's CDN. Uploads are validated by **image signature (magic bytes)** rather than the client-declared MIME type, filenames are server-generated UUIDs, and a 50-images/day/account cap protects the local disk fallback.
- The password strength policy is enforced on **sign-up, password reset, password change and set-password**, not just registration.
- `isFeatured` is admin-only: a manager cannot place their own package on the homepage grid or at the top of AI recommendations.
- Public package detail never exposes a manager's personal address; only admins see it.
- Unauthenticated payment callbacks cannot destroy a payment: they never run without a validation id, validation ids issued for a *different* transaction are ignored, and a valid gateway result **recovers** a transaction that a forged fail/cancel callback had marked `Failed`, so a captured payment can never be silently dropped or charged twice.
- Transaction ids carry 64 bits of randomness; booking requests are de-duplicated and capped per customer to stop manager inbox flooding.
- BetterAuth's rate limiter resolves the real client IP behind the proxy (`advanced.ipAddress`), so limits are per visitor instead of one shared bucket.

---

## Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| Server exits at startup: `Missing required environment variable: MONGODB_URI` | `.env` not loaded or `MONGODB_URI` empty. Check `.env` and working directory. |
| `BETTER_AUTH_SECRET is required and must be at least 32 characters long.` | Generate a longer secret (see Environment Variables). |
| `Could not connect to MongoDB` | MongoDB is not running or Atlas IP allow-list/credentials are wrong. |
| Login succeeds but API calls return `401` | Send `Authorization: Bearer <token>` and obtain a fresh token from `GET /api/auth/token` using the session cookie. Tokens expire after `JWT_EXPIRATION`. |
| Manager gets `403` after role change/deactivation | Manager profile is inactive, or role was changed in DB. Admin must reactivate the manager (`PATCH /api/admin/managers/:userId/status`) or restore role. |
| Payment initiate returns `503` | `SSLCOMMERZ_STORE_ID` / `SSLCOMMERZ_STORE_PASSWORD` not set, or booking is not `Completed` (returns `409` in that case). |
| Payment callback redirects to `/payment/failed` | Verification rejected (amount/currency mismatch or invalid validation id), or the transaction was already failed. The customer can retry from the app; a late valid IPN still records the payment if the money was taken. |
| AI chat returns `503` | `GEMINI_API_KEY` is missing on the server. |
| CORS error from the frontend | Add the exact frontend origin (scheme + host + port) to `CLIENT_URL` or `CLIENT_URLS`. |
| Images disappear after redeploy | Local `./uploads` is ephemeral on most hosts; configure Cloudinary or persistent disk. |
| `409` while accepting/rejecting/advancing a booking | Invalid state transition (e.g. booking already accepted/cancelled, or trying to skip `Preparation`/`In Progress`). Refresh booking status. |

---

## License

ISC — see `package.json`. Built for the CaterPro catering service management platform.
