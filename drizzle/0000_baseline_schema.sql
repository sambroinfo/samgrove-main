-- SAMGROVE Supabase Baseline Schema Migration (Non-Destructive / Idempotent)
-- Covers all 27 PostgreSQL tables defined in src/db/schema.ts.
-- Target: a fresh Supabase PostgreSQL database. Do not use to baseline legacy Cloud SQL.
--
-- SECURITY GATE: run as the Supabase postgres role. Public Data API roles are denied
-- schema access BEFORE any application table is created, preventing an exposure window
-- between the baseline and the following RLS migration.
--
-- Do not mark this migration as applied on an existing database without a reviewed
-- schema-drift and migration-history reconciliation.

DO $$
BEGIN
  IF current_user <> 'postgres' THEN
    RAISE EXCEPTION 'SAMGROVE Supabase baseline must run as the postgres migration role';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon')
     OR NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated')
     OR NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'service_role') THEN
    RAISE EXCEPTION 'Expected Supabase API roles anon, authenticated, and service_role were not found';
  END IF;
END $$;

REVOKE ALL ON SCHEMA public FROM PUBLIC, anon, authenticated, service_role;

ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  REVOKE ALL ON TABLES FROM PUBLIC, anon, authenticated, service_role;

ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public
  REVOKE ALL ON SEQUENCES FROM PUBLIC, anon, authenticated, service_role;

CREATE TABLE IF NOT EXISTS "platform_identities" (
  "id" serial PRIMARY KEY NOT NULL,
  "brand_name" text DEFAULT 'SAMGROVE' NOT NULL,
  "parent_company" text DEFAULT 'SR Tech & Communication' NOT NULL,
  "attribution_text" text DEFAULT 'SAMGROVE — A Technology Brand of SR Tech & Communication.' NOT NULL,
  "primary_market" text DEFAULT 'BD' NOT NULL,
  "default_currency" text DEFAULT 'BDT' NOT NULL,
  "supported_locales" jsonb DEFAULT '["en","bn"]'::jsonb NOT NULL,
  "supported_currencies" jsonb DEFAULT '["BDT","USD"]'::jsonb NOT NULL,
  "logo_asset_slot" text,
  "created_at" timestamp DEFAULT now() NOT NULL,
  "updated_at" timestamp DEFAULT now() NOT NULL
);

CREATE TABLE IF NOT EXISTS "tenants" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "slug" text NOT NULL,
  "name" text NOT NULL,
  "tenant_type" text DEFAULT 'external' NOT NULL,
  "status" text DEFAULT 'active' NOT NULL,
  "country_code" text DEFAULT 'BD' NOT NULL,
  "currency" text DEFAULT 'BDT' NOT NULL,
  "default_locale" text DEFAULT 'en' NOT NULL,
  "isolation_mode" text DEFAULT 'shared_rls' NOT NULL,
  "logo_url" text,
  "theme_config" jsonb NOT NULL,
  "contact_email" text,
  "created_at" timestamp DEFAULT now() NOT NULL,
  "updated_at" timestamp DEFAULT now() NOT NULL,
  CONSTRAINT "tenants_slug_unique" UNIQUE("slug")
);

CREATE TABLE IF NOT EXISTS "users" (
  "uid" text PRIMARY KEY NOT NULL,
  "email" text NOT NULL,
  "display_name" text,
  "is_platform_owner" boolean DEFAULT false NOT NULL,
  "status" text DEFAULT 'active' NOT NULL,
  "created_at" timestamp DEFAULT now() NOT NULL,
  "last_seen_at" timestamp DEFAULT now() NOT NULL
);

CREATE TABLE IF NOT EXISTS "roles" (
  "id" serial PRIMARY KEY NOT NULL,
  "slug" text NOT NULL,
  "name" text NOT NULL,
  "scope" text DEFAULT 'tenant' NOT NULL,
  "description" text NOT NULL,
  CONSTRAINT "roles_slug_unique" UNIQUE("slug")
);

CREATE TABLE IF NOT EXISTS "permissions" (
  "id" serial PRIMARY KEY NOT NULL,
  "key" text NOT NULL,
  "module_key" text NOT NULL,
  "description" text NOT NULL,
  CONSTRAINT "permissions_key_unique" UNIQUE("key")
);

CREATE TABLE IF NOT EXISTS "role_permissions" (
  "id" serial PRIMARY KEY NOT NULL,
  "role_id" integer NOT NULL,
  "permission_id" integer NOT NULL
);

CREATE TABLE IF NOT EXISTS "tenant_memberships" (
  "id" serial PRIMARY KEY NOT NULL,
  "tenant_id" uuid NOT NULL,
  "user_uid" text NOT NULL,
  "role_id" integer NOT NULL,
  "status" text DEFAULT 'active' NOT NULL,
  "created_at" timestamp DEFAULT now() NOT NULL
);

CREATE TABLE IF NOT EXISTS "platform_modules" (
  "key" text PRIMARY KEY NOT NULL,
  "name" text NOT NULL,
  "category" text NOT NULL,
  "description" text NOT NULL,
  "default_enabled" boolean DEFAULT false NOT NULL,
  "is_core" boolean DEFAULT false NOT NULL,
  "sort_order" integer DEFAULT 0 NOT NULL
);

CREATE TABLE IF NOT EXISTS "tenant_modules" (
  "id" serial PRIMARY KEY NOT NULL,
  "tenant_id" uuid NOT NULL,
  "module_key" text NOT NULL,
  "enabled" boolean DEFAULT false NOT NULL,
  "config" jsonb DEFAULT '{}'::jsonb NOT NULL,
  "updated_at" timestamp DEFAULT now() NOT NULL
);

CREATE TABLE IF NOT EXISTS "tenant_domains" (
  "id" serial PRIMARY KEY NOT NULL,
  "tenant_id" uuid NOT NULL,
  "hostname" text NOT NULL,
  "experience_type" text DEFAULT 'corporate' NOT NULL,
  "verification_token" text NOT NULL,
  "verification_status" text DEFAULT 'pending' NOT NULL,
  "ssl_status" text DEFAULT 'not_provisioned' NOT NULL,
  "is_primary" boolean DEFAULT false NOT NULL,
  "created_at" timestamp DEFAULT now() NOT NULL,
  CONSTRAINT "tenant_domains_hostname_unique" UNIQUE("hostname")
);

CREATE TABLE IF NOT EXISTS "software_products" (
  "id" serial PRIMARY KEY NOT NULL,
  "slug" text NOT NULL,
  "name" text NOT NULL,
  "tagline" text NOT NULL,
  "tagline_bn" text NOT NULL,
  "category" text NOT NULL,
  "description" text NOT NULL,
  "description_bn" text NOT NULL,
  "status" text DEFAULT 'active' NOT NULL,
  "logo_slot_url" text,
  "screenshot_slot_url" text,
  "supported_deployment_types" jsonb DEFAULT '["cloud","self_hosted"]'::jsonb NOT NULL,
  "base_pricing_bdt" integer DEFAULT 0 NOT NULL,
  "base_pricing_usd" integer DEFAULT 0 NOT NULL,
  "features" jsonb DEFAULT '[]'::jsonb NOT NULL,
  "modules" jsonb DEFAULT '[]'::jsonb NOT NULL,
  "sort_order" integer DEFAULT 0 NOT NULL,
  "updated_at" timestamp DEFAULT now() NOT NULL,
  CONSTRAINT "software_products_slug_unique" UNIQUE("slug")
);

CREATE TABLE IF NOT EXISTS "license_plans" (
  "id" serial PRIMARY KEY NOT NULL,
  "product_id" integer NOT NULL,
  "slug" text NOT NULL,
  "name" text NOT NULL,
  "license_type" text NOT NULL,
  "cloud_install_limit" integer DEFAULT 1 NOT NULL,
  "self_hosted_install_limit" integer DEFAULT 1 NOT NULL,
  "cloud_domain_limit" integer DEFAULT 1 NOT NULL,
  "self_hosted_domain_limit" integer DEFAULT 1 NOT NULL,
  "branch_limit" integer DEFAULT 1 NOT NULL,
  "offline_grace_days" integer DEFAULT 30 NOT NULL,
  "update_entitlement_months" integer DEFAULT 12 NOT NULL,
  "support_entitlement_months" integer DEFAULT 12 NOT NULL,
  "price_bdt" integer DEFAULT 0 NOT NULL,
  "price_usd" integer DEFAULT 0 NOT NULL,
  "included_modules" jsonb DEFAULT '[]'::jsonb NOT NULL,
  CONSTRAINT "license_plans_slug_unique" UNIQUE("slug")
);

CREATE TABLE IF NOT EXISTS "licensed_companies" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "company_code" text NOT NULL,
  "name" text NOT NULL,
  "legal_name" text,
  "primary_email" text NOT NULL,
  "phone" text,
  "country_code" text DEFAULT 'BD' NOT NULL,
  "billing_currency" text DEFAULT 'BDT' NOT NULL,
  "linked_tenant_id" uuid,
  "status" text DEFAULT 'active' NOT NULL,
  "created_at" timestamp DEFAULT now() NOT NULL,
  "updated_at" timestamp DEFAULT now() NOT NULL,
  CONSTRAINT "licensed_companies_company_code_unique" UNIQUE("company_code")
);

CREATE TABLE IF NOT EXISTS "company_licenses" (
  "id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "license_key" text NOT NULL,
  "license_key_hash" text,
  "license_key_masked" text,
  "company_id" uuid,
  "company_name" text NOT NULL,
  "company_email" text NOT NULL,
  "linked_tenant_id" uuid,
  "product_id" integer NOT NULL,
  "plan_id" integer NOT NULL,
  "license_type" text NOT NULL,
  "status" text DEFAULT 'active' NOT NULL,
  "installation_type_support" text DEFAULT 'hybrid' NOT NULL,
  "cloud_install_limit" integer DEFAULT 1 NOT NULL,
  "self_hosted_install_limit" integer DEFAULT 1 NOT NULL,
  "cloud_domain_limit" integer DEFAULT 1 NOT NULL,
  "self_hosted_domain_limit" integer DEFAULT 1 NOT NULL,
  "branch_limit" integer DEFAULT 1 NOT NULL,
  "offline_grace_days" integer DEFAULT 30 NOT NULL,
  "issued_at" timestamp DEFAULT now() NOT NULL,
  "expires_at" timestamp,
  "updates_until" timestamp,
  "support_until" timestamp,
  "last_renewed_at" timestamp,
  "suspended_at" timestamp,
  "suspended_reason" text,
  "revoked_at" timestamp,
  "revoked_reason" text,
  "entitled_modules" jsonb DEFAULT '[]'::jsonb NOT NULL,
  "entitled_addons" jsonb DEFAULT '[]'::jsonb NOT NULL,
  "notes" text,
  CONSTRAINT "company_licenses_license_key_unique" UNIQUE("license_key")
);

CREATE TABLE IF NOT EXISTS "company_branches" (
  "id" serial PRIMARY KEY NOT NULL,
  "license_id" uuid NOT NULL,
  "company_id" uuid,
  "branch_code" text NOT NULL,
  "branch_name" text NOT NULL,
  "city" text,
  "country_code" text DEFAULT 'BD' NOT NULL,
  "status" text DEFAULT 'active' NOT NULL,
  "created_at" timestamp DEFAULT now() NOT NULL
);

CREATE TABLE IF NOT EXISTS "license_installations" (
  "id" serial PRIMARY KEY NOT NULL,
  "license_id" uuid NOT NULL,
  "installation_uuid" text NOT NULL,
  "installation_type" text NOT NULL,
  "domain" text NOT NULL,
  "domain_verified" boolean DEFAULT false NOT NULL,
  "branch_code" text DEFAULT 'HQ' NOT NULL,
  "branch_name" text DEFAULT 'Headquarters' NOT NULL,
  "app_version" text DEFAULT '1.0.0' NOT NULL,
  "environment_label" text DEFAULT 'production' NOT NULL,
  "status" text DEFAULT 'active' NOT NULL,
  "revoked_at" timestamp,
  "revoked_reason" text,
  "last_validated_at" timestamp DEFAULT now() NOT NULL,
  "last_token_id" text,
  "created_at" timestamp DEFAULT now() NOT NULL,
  CONSTRAINT "license_installations_installation_uuid_unique" UNIQUE("installation_uuid")
);

CREATE TABLE IF NOT EXISTS "license_domains" (
  "id" serial PRIMARY KEY NOT NULL,
  "license_id" uuid NOT NULL,
  "installation_id" integer,
  "domain" text NOT NULL,
  "deployment_type" text DEFAULT 'self_hosted' NOT NULL,
  "txt_record_name" text NOT NULL,
  "verification_token" text NOT NULL,
  "verification_status" text DEFAULT 'pending' NOT NULL,
  "approval_status" text DEFAULT 'pending' NOT NULL,
  "last_checked_at" timestamp,
  "verified_at" timestamp,
  "approved_by_uid" text,
  "approved_at" timestamp,
  "removed_at" timestamp,
  "created_at" timestamp DEFAULT now() NOT NULL
);

CREATE TABLE IF NOT EXISTS "product_modules_catalog" (
  "id" serial PRIMARY KEY NOT NULL,
  "product_id" integer NOT NULL,
  "module_key" text NOT NULL,
  "name" text NOT NULL,
  "kind" text DEFAULT 'module' NOT NULL,
  "description" text NOT NULL,
  "price_bdt" integer DEFAULT 0 NOT NULL,
  "price_usd" integer DEFAULT 0 NOT NULL,
  "default_update_months" integer DEFAULT 12 NOT NULL
);

CREATE TABLE IF NOT EXISTS "license_entitlements" (
  "id" serial PRIMARY KEY NOT NULL,
  "license_id" uuid NOT NULL,
  "item_key" text NOT NULL,
  "item_name" text NOT NULL,
  "item_kind" text NOT NULL,
  "is_core" boolean DEFAULT false NOT NULL,
  "status" text DEFAULT 'active' NOT NULL,
  "purchased_at" timestamp DEFAULT now() NOT NULL,
  "expires_at" timestamp,
  "updates_until" timestamp,
  "support_until" timestamp,
  "granted_by_uid" text,
  "notes" text
);

CREATE TABLE IF NOT EXISTS "license_history_events" (
  "id" serial PRIMARY KEY NOT NULL,
  "license_id" uuid NOT NULL,
  "event_type" text NOT NULL,
  "actor_uid" text,
  "actor_email" text,
  "previous_state" jsonb DEFAULT '{}'::jsonb NOT NULL,
  "new_state" jsonb DEFAULT '{}'::jsonb NOT NULL,
  "reason" text,
  "created_at" timestamp DEFAULT now() NOT NULL
);

CREATE TABLE IF NOT EXISTS "software_releases" (
  "id" serial PRIMARY KEY NOT NULL,
  "product_id" integer NOT NULL,
  "version" text NOT NULL,
  "channel" text DEFAULT 'stable' NOT NULL,
  "checksum_sha256" text NOT NULL,
  "min_compatible_version" text DEFAULT '1.0.0' NOT NULL,
  "release_notes" text NOT NULL,
  "approval_status" text DEFAULT 'pending' NOT NULL,
  "approved_by_uid" text,
  "approved_at" timestamp,
  "created_at" timestamp DEFAULT now() NOT NULL
);

CREATE TABLE IF NOT EXISTS "installation_update_logs" (
  "id" serial PRIMARY KEY NOT NULL,
  "license_id" uuid NOT NULL,
  "installation_id" integer NOT NULL,
  "release_id" integer,
  "from_version" text NOT NULL,
  "to_version" text NOT NULL,
  "checksum_verified" boolean DEFAULT false NOT NULL,
  "outcome" text NOT NULL,
  "details" jsonb DEFAULT '{}'::jsonb NOT NULL,
  "created_at" timestamp DEFAULT now() NOT NULL
);

CREATE TABLE IF NOT EXISTS "licensing_idempotency_keys" (
  "id" serial PRIMARY KEY NOT NULL,
  "idempotency_key" text NOT NULL,
  "scope" text NOT NULL,
  "request_hash" text NOT NULL,
  "status_code" integer NOT NULL,
  "response_body" jsonb NOT NULL,
  "created_at" timestamp DEFAULT now() NOT NULL
);

CREATE TABLE IF NOT EXISTS "license_transfer_requests" (
  "id" serial PRIMARY KEY NOT NULL,
  "license_id" uuid NOT NULL,
  "installation_id" integer,
  "request_type" text NOT NULL,
  "requested_by_email" text NOT NULL,
  "current_value" text NOT NULL,
  "requested_value" text NOT NULL,
  "reason" text NOT NULL,
  "status" text DEFAULT 'pending' NOT NULL,
  "reviewed_by_uid" text,
  "reviewed_at" timestamp,
  "created_at" timestamp DEFAULT now() NOT NULL
);

CREATE TABLE IF NOT EXISTS "license_validation_logs" (
  "id" serial PRIMARY KEY NOT NULL,
  "license_id" uuid NOT NULL,
  "installation_uuid" text NOT NULL,
  "event_type" text NOT NULL,
  "outcome" text NOT NULL,
  "ip_address" text,
  "details" jsonb DEFAULT '{}'::jsonb NOT NULL,
  "created_at" timestamp DEFAULT now() NOT NULL
);

CREATE TABLE IF NOT EXISTS "audit_logs" (
  "id" serial PRIMARY KEY NOT NULL,
  "actor_uid" text,
  "actor_email" text,
  "tenant_id" uuid,
  "action" text NOT NULL,
  "resource_type" text NOT NULL,
  "resource_id" text,
  "metadata" jsonb DEFAULT '{}'::jsonb NOT NULL,
  "created_at" timestamp DEFAULT now() NOT NULL
);

CREATE TABLE IF NOT EXISTS "samgrove_inquiries" (
  "id" serial PRIMARY KEY NOT NULL,
  "tenant_id" uuid NOT NULL,
  "full_name" text NOT NULL,
  "company_name" text NOT NULL,
  "email" text NOT NULL,
  "country_code" text DEFAULT 'BD' NOT NULL,
  "product_slug" text NOT NULL,
  "deployment_preference" text DEFAULT 'cloud' NOT NULL,
  "message" text NOT NULL,
  "status" text DEFAULT 'new' NOT NULL,
  "created_at" timestamp DEFAULT now() NOT NULL
);

-- Guarded Foreign Keys (idempotent if constraints already exist)
DO $$
BEGIN
  ALTER TABLE "audit_logs" ADD CONSTRAINT "audit_logs_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE set null ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  ALTER TABLE "company_branches" ADD CONSTRAINT "company_branches_license_id_company_licenses_id_fk" FOREIGN KEY ("license_id") REFERENCES "public"."company_licenses"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  ALTER TABLE "company_branches" ADD CONSTRAINT "company_branches_company_id_licensed_companies_id_fk" FOREIGN KEY ("company_id") REFERENCES "public"."licensed_companies"("id") ON DELETE set null ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  ALTER TABLE "company_licenses" ADD CONSTRAINT "company_licenses_company_id_licensed_companies_id_fk" FOREIGN KEY ("company_id") REFERENCES "public"."licensed_companies"("id") ON DELETE set null ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  ALTER TABLE "company_licenses" ADD CONSTRAINT "company_licenses_linked_tenant_id_tenants_id_fk" FOREIGN KEY ("linked_tenant_id") REFERENCES "public"."tenants"("id") ON DELETE set null ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  ALTER TABLE "company_licenses" ADD CONSTRAINT "company_licenses_product_id_software_products_id_fk" FOREIGN KEY ("product_id") REFERENCES "public"."software_products"("id") ON DELETE no action ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  ALTER TABLE "company_licenses" ADD CONSTRAINT "company_licenses_plan_id_license_plans_id_fk" FOREIGN KEY ("plan_id") REFERENCES "public"."license_plans"("id") ON DELETE no action ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  ALTER TABLE "installation_update_logs" ADD CONSTRAINT "installation_update_logs_license_id_company_licenses_id_fk" FOREIGN KEY ("license_id") REFERENCES "public"."company_licenses"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'public."installation_update_logs"'::regclass
      AND contype = 'f'
      AND pg_get_constraintdef(oid) LIKE 'FOREIGN KEY (installation_id) REFERENCES license_installations(id)%'
  ) THEN
    ALTER TABLE "installation_update_logs" ADD CONSTRAINT "installation_update_logs_installation_id_license_installations_id_fk" FOREIGN KEY ("installation_id") REFERENCES "public"."license_installations"("id") ON DELETE cascade ON UPDATE no action;
  END IF;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  ALTER TABLE "installation_update_logs" ADD CONSTRAINT "installation_update_logs_release_id_software_releases_id_fk" FOREIGN KEY ("release_id") REFERENCES "public"."software_releases"("id") ON DELETE set null ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  ALTER TABLE "license_domains" ADD CONSTRAINT "license_domains_license_id_company_licenses_id_fk" FOREIGN KEY ("license_id") REFERENCES "public"."company_licenses"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  ALTER TABLE "license_domains" ADD CONSTRAINT "license_domains_installation_id_license_installations_id_fk" FOREIGN KEY ("installation_id") REFERENCES "public"."license_installations"("id") ON DELETE set null ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  ALTER TABLE "license_entitlements" ADD CONSTRAINT "license_entitlements_license_id_company_licenses_id_fk" FOREIGN KEY ("license_id") REFERENCES "public"."company_licenses"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  ALTER TABLE "license_history_events" ADD CONSTRAINT "license_history_events_license_id_company_licenses_id_fk" FOREIGN KEY ("license_id") REFERENCES "public"."company_licenses"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  ALTER TABLE "license_installations" ADD CONSTRAINT "license_installations_license_id_company_licenses_id_fk" FOREIGN KEY ("license_id") REFERENCES "public"."company_licenses"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  ALTER TABLE "license_plans" ADD CONSTRAINT "license_plans_product_id_software_products_id_fk" FOREIGN KEY ("product_id") REFERENCES "public"."software_products"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  ALTER TABLE "license_transfer_requests" ADD CONSTRAINT "license_transfer_requests_license_id_company_licenses_id_fk" FOREIGN KEY ("license_id") REFERENCES "public"."company_licenses"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'public."license_transfer_requests"'::regclass
      AND contype = 'f'
      AND pg_get_constraintdef(oid) LIKE 'FOREIGN KEY (installation_id) REFERENCES license_installations(id)%'
  ) THEN
    ALTER TABLE "license_transfer_requests" ADD CONSTRAINT "license_transfer_requests_installation_id_license_installations_id_fk" FOREIGN KEY ("installation_id") REFERENCES "public"."license_installations"("id") ON DELETE set null ON UPDATE no action;
  END IF;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  ALTER TABLE "license_validation_logs" ADD CONSTRAINT "license_validation_logs_license_id_company_licenses_id_fk" FOREIGN KEY ("license_id") REFERENCES "public"."company_licenses"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  ALTER TABLE "licensed_companies" ADD CONSTRAINT "licensed_companies_linked_tenant_id_tenants_id_fk" FOREIGN KEY ("linked_tenant_id") REFERENCES "public"."tenants"("id") ON DELETE set null ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  ALTER TABLE "product_modules_catalog" ADD CONSTRAINT "product_modules_catalog_product_id_software_products_id_fk" FOREIGN KEY ("product_id") REFERENCES "public"."software_products"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  ALTER TABLE "role_permissions" ADD CONSTRAINT "role_permissions_role_id_roles_id_fk" FOREIGN KEY ("role_id") REFERENCES "public"."roles"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  ALTER TABLE "role_permissions" ADD CONSTRAINT "role_permissions_permission_id_permissions_id_fk" FOREIGN KEY ("permission_id") REFERENCES "public"."permissions"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  ALTER TABLE "samgrove_inquiries" ADD CONSTRAINT "samgrove_inquiries_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  ALTER TABLE "software_releases" ADD CONSTRAINT "software_releases_product_id_software_products_id_fk" FOREIGN KEY ("product_id") REFERENCES "public"."software_products"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  ALTER TABLE "tenant_domains" ADD CONSTRAINT "tenant_domains_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  ALTER TABLE "tenant_memberships" ADD CONSTRAINT "tenant_memberships_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  ALTER TABLE "tenant_memberships" ADD CONSTRAINT "tenant_memberships_user_uid_users_uid_fk" FOREIGN KEY ("user_uid") REFERENCES "public"."users"("uid") ON DELETE cascade ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  ALTER TABLE "tenant_memberships" ADD CONSTRAINT "tenant_memberships_role_id_roles_id_fk" FOREIGN KEY ("role_id") REFERENCES "public"."roles"("id") ON DELETE no action ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  ALTER TABLE "tenant_modules" ADD CONSTRAINT "tenant_modules_tenant_id_tenants_id_fk" FOREIGN KEY ("tenant_id") REFERENCES "public"."tenants"("id") ON DELETE cascade ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$
BEGIN
  ALTER TABLE "tenant_modules" ADD CONSTRAINT "tenant_modules_module_key_platform_modules_key_fk" FOREIGN KEY ("module_key") REFERENCES "public"."platform_modules"("key") ON DELETE cascade ON UPDATE no action;
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

-- Idempotent Indexes
CREATE INDEX IF NOT EXISTS "audit_logs_tenant_idx" ON "audit_logs" USING btree ("tenant_id");
CREATE UNIQUE INDEX IF NOT EXISTS "company_branches_lic_code_idx" ON "company_branches" USING btree ("license_id","branch_code");
CREATE INDEX IF NOT EXISTS "company_licenses_product_idx" ON "company_licenses" USING btree ("product_id");
CREATE INDEX IF NOT EXISTS "company_licenses_company_idx" ON "company_licenses" USING btree ("company_id");
CREATE INDEX IF NOT EXISTS "company_licenses_key_hash_idx" ON "company_licenses" USING btree ("license_key_hash");
CREATE INDEX IF NOT EXISTS "install_update_logs_lic_idx" ON "installation_update_logs" USING btree ("license_id");
CREATE UNIQUE INDEX IF NOT EXISTS "license_domains_lic_domain_idx" ON "license_domains" USING btree ("license_id","domain");
CREATE UNIQUE INDEX IF NOT EXISTS "license_entitlements_unique_idx" ON "license_entitlements" USING btree ("license_id","item_kind","item_key");
CREATE INDEX IF NOT EXISTS "license_history_license_idx" ON "license_history_events" USING btree ("license_id");
CREATE INDEX IF NOT EXISTS "license_install_license_idx" ON "license_installations" USING btree ("license_id");
CREATE INDEX IF NOT EXISTS "license_val_logs_license_idx" ON "license_validation_logs" USING btree ("license_id");
CREATE UNIQUE INDEX IF NOT EXISTS "licensed_companies_code_idx" ON "licensed_companies" USING btree ("company_code");
CREATE UNIQUE INDEX IF NOT EXISTS "licensing_idemp_scope_key_idx" ON "licensing_idempotency_keys" USING btree ("scope","idempotency_key");
CREATE UNIQUE INDEX IF NOT EXISTS "prod_mod_catalog_unique_idx" ON "product_modules_catalog" USING btree ("product_id","module_key");
CREATE UNIQUE INDEX IF NOT EXISTS "role_perm_unique_idx" ON "role_permissions" USING btree ("role_id","permission_id");
CREATE UNIQUE INDEX IF NOT EXISTS "software_releases_prod_ver_idx" ON "software_releases" USING btree ("product_id","version");
CREATE INDEX IF NOT EXISTS "tenant_domains_tenant_idx" ON "tenant_domains" USING btree ("tenant_id");
CREATE UNIQUE INDEX IF NOT EXISTS "tenant_member_unique_idx" ON "tenant_memberships" USING btree ("tenant_id","user_uid");
CREATE INDEX IF NOT EXISTS "tenant_member_user_idx" ON "tenant_memberships" USING btree ("user_uid");
CREATE UNIQUE INDEX IF NOT EXISTS "tenant_module_unique_idx" ON "tenant_modules" USING btree ("tenant_id","module_key");
CREATE UNIQUE INDEX IF NOT EXISTS "tenants_slug_idx" ON "tenants" USING btree ("slug");
