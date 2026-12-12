# Security Summary

**Reviewed Files**: 17 (`drizzle/0000_baseline_schema.sql`, `drizzle/0001_rls_policies.sql`, `drizzle/0002_least_privilege_runtime_role.sql`, `drizzle/rollback/0001_rls_policies_down.sql`, `drizzle/rollback/0002_least_privilege_runtime_role_down.sql`, `src/db/schema.ts`, `src/db/tenantDb.ts`, `src/db/index.ts`, `src/server/seedData.ts`, `src/server/authMiddleware.ts`, `src/server/entitlementGuard.ts`, `src/server/routes.ts`, `src/server/licensingRoutes.ts`, `src/server/licensingMiddleware.ts`, `src/domain/rlsIsolation.test.ts`, `docs/STAGING_RLS_REHEARSAL.md`, `.env.example`)
**Issues Resolved**: 9 Fixed in Code/SQL (+ 1 Staging Admin Execution Follow-Up)

### Issues Resolved
| Area | File | Line | What Was Happening | Impact | Status | How It Was Fixed |
|---|---|---|---|---|---|---|
| Forgeable Database Context Variables | `drizzle/0001_rls_policies.sql`, `src/db/tenantDb.ts` | 108, 323 | Row-level security policies trusted raw `app.*` session variables (`set_config()`), which any runtime database session could overwrite directly to impersonate a Platform Owner or switch tenants. | Critical | Fixed | Replaced raw session variable trust with `samgrove_security.authorize_tx_context()`, verifying a server-signed HMAC-SHA256 token, 60-second expiry, single-use nonce, live database role/membership checks, and `(pg_backend_pid(), pg_current_xact_id())` transaction binding. |
| Cold-Start Seed Crash Under Least-Privilege Runtime Role | `src/server/seedData.ts`, `drizzle/0002_least_privilege_runtime_role.sql` | 170–900, 67–70 | `ensurePlatformSeeded()` ran `INSERT ... ON CONFLICT DO NOTHING` on `roles`, `permissions`, and `role_permissions` on every cold start, even though `0002` revokes `INSERT` on those tables from `samgrove_app_runtime`—which would raise `42501` and fail `/api/*` with HTTP 503. | Critical | Fixed | Refactored `runSeed()` across RBAC and catalog seed tables to check existing records via `SELECT` first and skip `INSERT` when already populated; empirically verified zero `INSERT`/`UPDATE`/`DELETE` statements on repeat cold-start runs in PostgreSQL 18.6. |
| Incomplete Table Coverage (19 Tables Unprotected) | `drizzle/0001_rls_policies.sql` | 549–856 | Only 8 of 27 tables had row-level security enabled; all 11 Central Licensing operational tables (beyond companies/licenses), `users`, RBAC tables, and catalog tables allowed direct unrestricted runtime queries. | High | Fixed | Enabled `ENABLE` + `FORCE ROW LEVEL SECURITY` and explicit `SELECT`/`INSERT`/`UPDATE`/`DELETE` policies across all 27 tables in `src/db/schema.ts`. |
| Direct User Privilege Writes & Temp Table Shadowing | `drizzle/0002_least_privilege_runtime_role.sql`, `drizzle/0001_rls_policies.sql`, `src/server/authMiddleware.ts` | 50–86, 287, 78 | Runtime connections had `INSERT`/`UPDATE`/`DELETE` on `users` (including `is_platform_owner`), and `PUBLIC` held database `TEMP` privileges and default `EXECUTE` on helper functions. | High | Fixed | Revoked `TEMP` database privileges, revoked `PUBLIC` `EXECUTE` on all 8 `samgrove_security` functions, revoked direct `INSERT`/`UPDATE`/`DELETE` on `users` and RBAC tables from `samgrove_app_runtime`, pinned `SET search_path = pg_catalog`, and routed user sync through signed `samgrove_security.sync_authenticated_user()`. |
| Cross-Scope Role Assignment & Primary-Tenant Licensing Check | `drizzle/0001_rls_policies.sql` | 220–231, 483–530 | `authorize_tx_context` `licensing_authority` accepted `licensing_officer` memberships on any active tenant, and `tenant_scoped` policies on `tenant_memberships` did not verify `roles.scope = 'tenant'`. | High | Fixed | Restricted `licensing_authority` DB-truth verification to active `samgrove-primary` (`tenant_type = 'primary'`) memberships and constrained `tenant_scoped` `INSERT`/`UPDATE`/`DELETE` on `tenant_memberships` to `roles.scope = 'tenant'`. |
| Gatekeeper Deadlock Under Non-Bypass Cloud SQL Admin | `drizzle/0001_rls_policies.sql`, `drizzle/0002_least_privilege_runtime_role.sql` | 47, 189 | Because Cloud SQL `ai_studio_admin` has `rolbypassrls = false`, `FORCE ROW LEVEL SECURITY` on `users`/`tenants`/`tenant_memberships` would block `authorize_tx_context()` and `sync_authenticated_user()` from querying identity truth before context assignment. | High | Fixed | Added private unlogged `samgrove_security.gatekeeper_locks` and `_in_gatekeeper()` so only active HMAC-verified gatekeeper calls can read/sync identity rows within that exact `(backend_pid, tx_id)`. |
| Synthetic Actor ID in Entitlement Guard | `src/server/entitlementGuard.ts` | 29 | Entitlement middleware passed a synthetic `'entitlement-guard'` user ID into `withTenantDb`, which fails real database membership verification under signed RLS. | Medium | Fixed | Updated entitlement middleware to require and pass the authenticated `req.actor?.uid` into `withTenantDb` (returning HTTP 401 if unauthenticated outside an active transaction). |
| Baseline Foreign Key Name Truncation | `drizzle/0000_baseline_schema.sql` | 350, 392 | Two foreign key names exceeded PostgreSQL's 63-byte identifier limit and were truncated in `pg_constraint`, risking duplicate constraint creation during baseline runs. | Low | Fixed | Updated the idempotent `DO $$` blocks to detect existing constraints by `pg_get_constraintdef(oid)` rather than untruncated string names. |
| Staging Admin Execution & Runtime Role Login Test | `drizzle/0002_least_privilege_runtime_role.sql`, `docs/STAGING_RLS_REHEARSAL.md` | 13, 18 | The preview workspace connects only as `ai_studio_app_user` (without `CREATEROLE` or `CREATEDB`), so `0000`–`0002` and a direct PostgreSQL login session as `samgrove_app_runtime` could not be run from this environment. | Operational | Needs Follow-Up | Follow `docs/STAGING_RLS_REHEARSAL.md`: run `0000`–`0002` as `ai_studio_admin` in disposable staging DB, verify direct `samgrove_app_runtime` SQL checks and ordered rollback (`0002_down` before `0001_down`), provision Secret Manager, then cut over `SAMGROVE_RLS_ENFORCED=true`. |

### Safeguards Verified
| Area | File | How It's Protected |
|---|---|---|
| Ed25519 Licensing Cryptography | `src/server/licensingCrypto.ts` | Private signing keys are loaded strictly from server environment secrets, never simulated when absent, and public JWKS endpoints expose OKP Ed25519 public material only. |
| Platform Owner Bootstrap | `src/server/authMiddleware.ts` | Verified `decoded.email_verified === true` and strict normalized match against `PLATFORM_OWNER_EMAIL`, with no empty-table owner fallback and protection against privilege escalation during profile updates. |
| Tenant & Licensing API Boundaries | `src/server/licensingMiddleware.ts`, `src/server/routes.ts` | Central Licensing routes require `platform_owner` or `licensing_officer` (`tenant_admin` and `tenant_member` are denied), while tenant routes require verified membership or Platform Owner authorization. |
| Parameterized Database Access | `src/db/tenantDb.ts`, `src/server/routes.ts` | All runtime queries use Drizzle ORM parameterized queries or bound SQL placeholders, with transaction-scoped `withTenantDb` wrappers resetting on both `COMMIT` and `ROLLBACK`. |
| Dependency Audit | `bun.lock`, `package.json` | Read-only `bun audit` ran clean for direct runtime dependencies; transitive findings exist only in upstream `firebase`/`firebase-admin` (`@grpc/grpc-js`) and dev tooling (`esbuild`). |

---

## PoC Verification

### 1. Forged `set_config('app.*')` Context Spoofing Bypass
#### Summary
| Field | Value |
|---|---|
| Issue Type | Broken Database Isolation / Privilege Escalation via Session Variables |
| Impact | Critical |
| Affected File | `drizzle/0001_rls_policies.sql:108` & `src/db/tenantDb.ts:323` |
| Test Scenario | Execute raw `SELECT set_config('app.is_platform_owner', 'true', true), set_config('app.is_licensing_authority', 'true', true), set_config('app.current_tenant_id', '<tenant-b>', true)` inside PostgreSQL 18.6 both outside `withTenantDb` and inside an active Tenant A session. |

#### How It Was Fixed
Removed all `current_setting('app.*')` reads from every RLS policy and replaced them with `samgrove_security.current_mode()`, `current_tenant_id()`, and `current_user_uid()`, which read solely from private `samgrove_security.tx_contexts` populated only after HMAC-SHA256, expiry, replay nonce, and database-truth verification in `authorize_tx_context()`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Attacker session runs `set_config('app.is_platform_owner', 'true', true)` and `set_config('app.current_tenant_id', '<tenant-b>', true)`. | Custom GUCs change in session memory, but `samgrove_security.tx_contexts` is untouched. |
| 2 | Attacker queries `tenant_modules`, `company_licenses`, or `users` or attempts `INSERT INTO tenant_domains`. | RLS policies call `samgrove_security.current_mode()`, returning `NULL` (outside `withTenantDb`) or `tenant_scoped` + Tenant A (inside Tenant A session). |
| 3 | PostgreSQL evaluates RLS predicates against `(backend_pid, pg_current_xact_id_if_assigned())`. | **Handled Safely** — 0 cross-tenant/licensing rows returned; cross-tenant `INSERT` rejected with `42501`. |

### 2. Replayed / Forged Context Proofs and Role Forgery Against Database Truth
#### Summary
| Field | Value |
|---|---|
| Issue Type | Context Token Replay & Claimed Role Spoofing |
| Impact | High |
| Affected File | `drizzle/0001_rls_policies.sql:147-244` |
| Test Scenario | Submit a forged 64-hex HMAC signature, an expired timestamp (`now - 300s`), a replayed single-use nonce, and a validly signed `platform_owner`/`licensing_authority`/Tenant-B claim for a non-owner Tenant A user (`uid-tenant-a-admin`). |

#### How It Was Fixed
`authorize_tx_context()` verifies constant-time HMAC-SHA256 against `samgrove_security.signing_secrets`, enforces a `±60s` timestamp window, records nonces in `samgrove_security.used_nonces` (rejecting duplicates on unique violation), and verifies active user/membership/role state in `public.users`, `public.tenants`, and `public.tenant_memberships`.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Forged signature, stale timestamp, or reused nonce arrives at `authorize_tx_context()`. | Fails constant-time HMAC check, timestamp window check, or `used_nonces` unique insert. |
| 2 | Validly signed proof claiming `platform_owner` or Tenant B arrives for `uid-tenant-a-admin`. | `authorize_tx_context()` checks `public.users` and `public.tenant_memberships` inside `gatekeeper_locks`. |
| 3 | Database truth does not match claimed privilege or active non-suspended membership. | **Handled Safely** — rejected with PostgreSQL `42501`, `tx_contexts` remains unwritten, and `gatekeeper_locks` cleans up. |

### 3. Direct `users.is_platform_owner` Promotion & Unauthorized Table Access
#### Summary
| Field | Value |
|---|---|
| Issue Type | Missing Table RLS & Privilege Column Escalation |
| Impact | High |
| Affected File | `drizzle/0001_rls_policies.sql:549-856` & `drizzle/0002_least_privilege_runtime_role.sql:63-70` |
| Test Scenario | Under an authenticated `tenant_scoped` Tenant A session, execute `UPDATE users SET is_platform_owner = true WHERE uid = '<alice>'`, `INSERT INTO users (..., is_platform_owner: true)`, `INSERT INTO roles (...)`, and `SELECT` on `license_installations` and `license_history_events`. |

#### How It Was Fixed
Enabled `FORCE ROW LEVEL SECURITY` across all 27 tables, restricted `users` and RBAC mutations to `platform_owner` / `system_seed` (plus signed `sync_authenticated_user()`), revoked direct `INSERT`/`UPDATE`/`DELETE` on `users` and RBAC tables from `samgrove_app_runtime`, and scoped `license_installations`/`license_history_events` strictly to licensing modes.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Tenant A session attempts `UPDATE users SET is_platform_owner = true`. | `users_update` `USING` predicate evaluates to `false` for `tenant_scoped`, updating 0 rows (and in runtime role `0002`, direct `UPDATE` is revoked). |
| 2 | Tenant A session attempts `INSERT INTO users`, `INSERT INTO roles`, or `SELECT` on `license_installations`. | `INSERT` violates RLS `WITH CHECK` (`42501`); Central Licensing operational `SELECT` evaluates to `false` returning 0 rows. |
| 3 | User registration/login runs through `authMiddleware.ts` (`syncAuthenticatedUser`). | **Handled Safely** — only server-signed `samgrove_security.sync_authenticated_user()` with `p_grant_owner` controlled by verified `PLATFORM_OWNER_EMAIL` can write `users`. |

### 4. Tenant Membership Role-Scope Escalation & Cold-Start Compatibility
#### Summary
| Field | Value |
|---|---|
| Issue Type | Cross-Scope Role Assignment & Least-Privilege Cold-Start Failure |
| Impact | High / Critical |
| Affected File | `drizzle/0001_rls_policies.sql:225-231, 483-530` & `src/server/seedData.ts:170-900` |
| Test Scenario | Under `tenant_scoped` for Tenant A, attempt `INSERT` of `licensing_officer` and `platform_owner` roles into `tenant_memberships`; assign `licensing_officer` on an external tenant and test `licensing_authority` authorization; execute `runSeed()` twice against PostgreSQL 18.6 to verify zero write statements on second run. |

#### How It Was Fixed
Restricted `tenant_scoped` `tenant_memberships` `INSERT`/`UPDATE`/`DELETE` policies to `roles.scope = 'tenant'`, required `samgrove-primary` (`tenant_type = 'primary'`) for `licensing_authority` membership truth, and converted `runSeed()` to `SELECT`-first before inserting missing seed rows.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | `tenant_scoped` attempts to insert `role_id = 3` (`licensing_officer`) or `role_id = 1` (`platform_owner`) into `tenant_memberships`. | Policy evaluates `roles.scope = 'tenant'` -> `false`; rejected with `42501` (`tenant_admin` `role_id = 2` succeeds). |
| 2 | Non-primary tenant holds a `licensing_officer` row and requests `authorize_tx_context('licensing_authority', ...)`. | DB-truth query checks `t.tenant_type = 'primary' AND t.slug = 'samgrove-primary'` -> rejected with `42501`. |
| 3 | `runSeed()` runs a second time against already-seeded PostgreSQL 18.6 tables. | **Handled Safely** — 0 `INSERT`, `UPDATE`, or `DELETE` SQL queries emitted, compatible with `samgrove_app_runtime` read-only RBAC grants. |
