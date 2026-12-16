# SAMGROVE Phase 01 Architecture & Implementation Documentation

**Official Attribution:** SAMGROVE — A Technology Brand of SR Tech & Communication.

> **Database deployment note (updated 2026-12-13):** This document's original Phase 01 deployment notes describe the earlier Cloud SQL environment and its historical 18-table snapshot. The current repository schema defines 27 tables. The new target is the separate Supabase project `samgrove-main` (PostgreSQL 17.12); its application schema has not yet been installed. See `docs/SUPABASE_POSTGRES_INTEGRATION.md` and `docs/SUPABASE_SECURITY_AUDIT.md` for the current target and migration gates.

## 1. Architecture Overview & Technology Decisions

SAMGROVE is implemented as a **Modular Monolith** with clear domain boundaries:

- **Frontend:** React 19 + TypeScript + Tailwind CSS v4 + React Router + Framer Motion + Three.js (`EcosystemHeroCanvas`).
- **Backend:** Express (`server.ts`, `src/server/*`) serving API routes on `/api/*` and Vite middleware / compiled SPA assets on port `3000`.
- **Database:** PostgreSQL managed with Drizzle ORM (`src/db/schema.ts`, `src/db/index.ts`). The new Supabase target uses separate migration and NOBYPASSRLS runtime identities with verified CA TLS; production migrations remain gated.
- **Authentication:** Firebase Authentication (Google Sign-In) with server-side ID Token verification via `firebase-admin` (`src/server/authMiddleware.ts`).
- **Central Licensing Authority:** Independent EdDSA (Ed25519) asymmetric JWS entitlement engine (`jose` + `src/server/licensingCrypto.ts` + `src/domain/licensingRules.ts`).

### Historical deployment trade-offs

1. **Earlier Cloud SQL PostgreSQL + Firebase Auth deployment:** The original Phase 01 environment used Cloud SQL for PostgreSQL. Those notes are historical and do not describe the new Supabase target.
2. **Direct Three.js `useRef` Mount instead of `@react-three/fiber`:** Avoids React 19 peer dependency conflicts with `three@0.186.0` and enables explicit software-WebGL (`afterDraw`) frame pacing, `RoomEnvironment` PBR lighting, and zero-GC render loops.

## 2. Database Schema & Migrations

The current Drizzle schema and baseline define 27 PostgreSQL tables across:

- **Platform & Identity:** platform identity, users, roles, permissions, role permissions, audit logs.
- **Multi-Tenant Core:** tenants, tenant memberships, platform modules, tenant modules, tenant domains, inquiries.
- **Catalog & Central Licensing Authority:** software products, license plans, licensed companies, company licenses, installations, domains, entitlements, releases, transfer requests, validation/history/update logs, idempotency keys, and branches.

RLS policies for all 27 tables are defined in `drizzle/0001_rls_policies.sql`. Supabase-specific baseline and runtime grants are documented in the current integration guide. Do not run migrations against the production target until the separate rehearsal and approval gates pass.

## 3. Environment & Setup Requirements

See `.env.example`:

- `DATABASE_RUNTIME_URL`: dedicated SAMGROVE application runtime login; never use the Supabase `postgres` or `service_role` identity.
- `DATABASE_MIGRATION_URL`: administrative migration identity, used only for controlled migration work.
- `DATABASE_SSL_CA_PATH`: local path to the downloaded Supabase root CA certificate.
- Legacy `SQL_HOST`, `SQL_USER`, `SQL_PASSWORD`, `SQL_DB_NAME`, `SQL_ADMIN_USER`, and `SQL_ADMIN_PASSWORD` remain only for the previous non-Supabase PostgreSQL environment.
- `PLATFORM_OWNER_EMAIL`: email designated as SAMGROVE Platform Owner.
- `SAMGROVE_LICENSE_PRIVATE_KEY` and `SAMGROVE_LICENSE_PUBLIC_KEY`: server-side signing and public verification keys.

## 4. Phase 01–06 Implementation Checklist

- [ ] **Phase 01 (In Progress):** Modular monolith, 27-table PostgreSQL schema, Firebase Auth + RBAC, Platform Owner Console, SAMGROVE Primary Tenant Dashboard, public website + 3D hero, four flagship product specifications, and Ed25519 Central Licensing Authority. Completion still requires production API routing, dedicated runtime-secret provisioning, a disposable PostgreSQL 17 migration rehearsal, replay-safe RLS acceptance, and verified production database integration.
- [ ] **Phase 02:** Theme engine runtime renderer, storefront checkout, physical/digital inventory & order management.
- [ ] **Phase 03:** Real payment gateway (SSLCommerz / bKash / Stripe), courier booking, multi-vendor & reseller portals.
- [ ] **Phase 04:** Full CRM pipeline, HRM, double-entry finance/accounting, analytics.
- [ ] **Phase 05:** AI workflow automation, helpdesk, voice ops, marketing campaigns.
- [ ] **Phase 06:** Enterprise dedicated DB routing, full load/security audit, production SSL edge automation.
