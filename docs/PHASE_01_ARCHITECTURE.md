# SAMGROVE Phase 01 Architecture & Implementation Documentation

**Official Attribution:** SAMGROVE — A Technology Brand of SR Tech & Communication.

## 1. Architecture Overview & Technology Decisions

SAMGROVE is implemented as a **Modular Monolith** with clear domain boundaries:

- **Frontend:** React 19 + TypeScript + Tailwind CSS v4 + React Router + Framer Motion + Three.js (`EcosystemHeroCanvas`).
- **Backend:** Express (`server.ts`, `src/server/*`) serving API routes on `/api/*` and Vite middleware / compiled SPA assets on port `3000`.
- **Database:** Google Cloud SQL for PostgreSQL (`asia-southeast1`) managed with Drizzle ORM (`src/db/schema.ts`, `src/db/index.ts`, `drizzle/0001_rls_policies.sql`).
- **Authentication:** Firebase Authentication (Google Sign-In) with server-side ID Token verification via `firebase-admin` (`src/server/authMiddleware.ts`).
- **Central Licensing Authority:** Independent EdDSA (Ed25519) asymmetric JWS entitlement engine (`jose` + `src/server/licensingCrypto.ts` + `src/domain/licensingRules.ts`).

### Trade-offs Explained
1. **Cloud SQL PostgreSQL + Firebase Auth instead of Supabase:** Cloud SQL Developer Edition was provisioned directly in this AI Studio environment, providing standard PostgreSQL relational tables, Drizzle ORM type-safety, Row Level Security foundations, and Google OAuth authentication without third-party hosting dependencies.
2. **Direct Three.js `useRef` Mount instead of `@react-three/fiber`:** Avoids React 19 peer dependency conflicts with `three@0.186.0` and enables explicit software-WebGL (`afterDraw`) frame pacing, `RoomEnvironment` PBR lighting, and zero-GC render loops.

## 2. Database Schema & Migrations

18 tables defined in `src/db/schema.ts` and pushed to Cloud SQL:
- **Platform & Identity:** `platform_identities`, `users`, `roles`, `permissions`, `role_permissions`, `audit_logs`
- **Multi-Tenant Core:** `tenants`, `tenant_memberships`, `platform_modules` (30 modules), `tenant_modules`, `tenant_domains`, `samgrove_inquiries`
- **Catalog & Central Licensing Authority:** `software_products` (Campus Suite, Bohor, Sebakit, BikriBolt), `license_plans`, `company_licenses`, `license_installations`, `license_transfer_requests`, `license_validation_logs`

PostgreSQL Row Level Security policies are documented in `drizzle/0001_rls_policies.sql`.

## 3. Environment & Setup Requirements

See `.env.example`:
- `SQL_HOST`, `SQL_USER`, `SQL_PASSWORD`, `SQL_DB_NAME`, `SQL_ADMIN_USER`, `SQL_ADMIN_PASSWORD` (auto-injected by Cloud SQL runtime)
- `PLATFORM_OWNER_EMAIL` (email designated as SAMGROVE Platform Owner; falls back to first authenticated user if unset)
- `SAMGROVE_LICENSE_PRIVATE_KEY` & `SAMGROVE_LICENSE_PUBLIC_KEY` (optional in dev; auto-generates an in-memory Ed25519 keypair when unset; set persistent PEM keys in production)

## 4. Phase 01–06 Implementation Checklist

- [x] **Phase 01:** Architecture, Cloud SQL PostgreSQL schema, Firebase Auth + RBAC, Platform Owner Console, SAMGROVE Primary Tenant Dashboard, Public Website + 3D Hero, 4-Product Catalog (`Campus Suite`, `Bohor`, `Sebakit`, `BikriBolt`), Central Licensing Authority + Ed25519 JWS Verifier.
- [ ] **Phase 02:** Theme engine runtime renderer, storefront checkout, physical/digital inventory & order management.
- [ ] **Phase 03:** Real payment gateway (SSLCommerz / bKash / Stripe), courier booking, multi-vendor & reseller portals.
- [ ] **Phase 04:** Full CRM pipeline, HRM, double-entry finance/accounting, analytics.
- [ ] **Phase 05:** AI workflow automation, helpdesk, voice ops, marketing campaigns.
- [ ] **Phase 06:** Enterprise dedicated DB routing, full load/security audit, production SSL edge automation.
