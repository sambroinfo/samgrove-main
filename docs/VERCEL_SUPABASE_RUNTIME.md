# Vercel + Supabase Runtime

## Runtime layout

- Vercel serves the Vite application from `dist`.
- `api/health.js` provides a health response without importing database modules.
- `api/index.js` adapts the existing Express router to a single Vercel Node Function. The `/api/(.*)` rewrite forwards the route path as a query parameter.
- Supabase PostgreSQL is the application database. Google Cloud Run is not part of this deployment path.

## Required Vercel environment variables

Configure these in Preview first, then Production only after rehearsal:

- `DATABASE_RUNTIME_URL`: connection URL for the dedicated `samgrove_app_runtime` LOGIN role with NOBYPASSRLS. Do not use `postgres`, `service_role`, or a migration/admin identity.
- `DATABASE_SSL_CA_CERT`: PEM contents of the official Supabase PostgreSQL root CA certificate. Store as a sensitive environment variable.
- `SAMGROVE_RLS_CONTEXT_SECRET`: a randomly generated secret of at least 32 characters. Keep `SAMGROVE_RLS_ENFORCED=false` until the replay-protection blocker is resolved and rehearsal passes.
- `PLATFORM_OWNER_EMAIL`: verified owner email used by the owner-bootstrap policy.

Firebase Admin token verification must also be provisioned using a secure server-side identity mechanism supported by the deployment environment. Do not put service-account JSON in source control.

## Migration safety

The three SQL migrations under `drizzle/` are not production-ready until the documented disposable PostgreSQL 17 rehearsal passes. The current audit records an unresolved nonce rollback/replay caveat and requires verification of hosted Supabase SECURITY DEFINER ownership and ACL behavior.

Do not apply migrations to Production or enable signed RLS enforcement until those gates pass.
