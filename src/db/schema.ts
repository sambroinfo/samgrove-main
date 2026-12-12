import { relations } from 'drizzle-orm';
import {
  boolean,
  index,
  integer,
  jsonb,
  pgTable,
  serial,
  text,
  timestamp,
  uniqueIndex,
  uuid,
} from 'drizzle-orm/pg-core';

export interface ThemeConfig {
  mode: 'dark' | 'light';
  accentPrimary: string;
  accentSecondary: string;
  storefrontExperience:
    | 'corporate'
    | 'saas_store'
    | 'commerce'
    | 'digital_market'
    | 'marketplace'
    | 'product_site';
  headerNavigation: Array<{ label: string; href: string }>;
  customCssSanitized?: string;
}

export const platformIdentities = pgTable('platform_identities', {
  id: serial('id').primaryKey(),
  brandName: text('brand_name').notNull().default('SAMGROVE'),
  parentCompany: text('parent_company').notNull().default('SR Tech & Communication'),
  attributionText: text('attribution_text')
    .notNull()
    .default('SAMGROVE — A Technology Brand of SR Tech & Communication.'),
  primaryMarket: text('primary_market').notNull().default('BD'),
  defaultCurrency: text('default_currency').notNull().default('BDT'),
  supportedLocales: jsonb('supported_locales').$type<string[]>().notNull().default(['en', 'bn']),
  supportedCurrencies: jsonb('supported_currencies')
    .$type<string[]>()
    .notNull()
    .default(['BDT', 'USD']),
  logoAssetSlot: text('logo_asset_slot'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const tenants = pgTable(
  'tenants',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    slug: text('slug').notNull().unique(),
    name: text('name').notNull(),
    tenantType: text('tenant_type').notNull().default('external'), // 'primary' | 'external'
    status: text('status').notNull().default('active'), // 'active' | 'pending' | 'suspended'
    countryCode: text('country_code').notNull().default('BD'),
    currency: text('currency').notNull().default('BDT'),
    defaultLocale: text('default_locale').notNull().default('en'),
    isolationMode: text('isolation_mode').notNull().default('shared_rls'), // 'shared_rls' | 'dedicated_db_planned'
    logoUrl: text('logo_url'),
    themeConfig: jsonb('theme_config').$type<ThemeConfig>().notNull(),
    contactEmail: text('contact_email'),
    createdAt: timestamp('created_at').defaultNow().notNull(),
    updatedAt: timestamp('updated_at').defaultNow().notNull(),
  },
  (table) => [uniqueIndex('tenants_slug_idx').on(table.slug)]
);

export const users = pgTable('users', {
  uid: text('uid').primaryKey(), // Firebase Auth UID
  email: text('email').notNull(),
  displayName: text('display_name'),
  isPlatformOwner: boolean('is_platform_owner').notNull().default(false),
  status: text('status').notNull().default('active'), // 'active' | 'suspended'
  createdAt: timestamp('created_at').defaultNow().notNull(),
  lastSeenAt: timestamp('last_seen_at').defaultNow().notNull(),
});

export const roles = pgTable('roles', {
  id: serial('id').primaryKey(),
  slug: text('slug').notNull().unique(),
  name: text('name').notNull(),
  scope: text('scope').notNull().default('tenant'), // 'platform' | 'tenant' | 'licensing'
  description: text('description').notNull(),
});

export const permissions = pgTable('permissions', {
  id: serial('id').primaryKey(),
  key: text('key').notNull().unique(), // e.g. 'tenant:read', 'licensing:issue'
  moduleKey: text('module_key').notNull(),
  description: text('description').notNull(),
});

export const rolePermissions = pgTable(
  'role_permissions',
  {
    id: serial('id').primaryKey(),
    roleId: integer('role_id')
      .references(() => roles.id, { onDelete: 'cascade' })
      .notNull(),
    permissionId: integer('permission_id')
      .references(() => permissions.id, { onDelete: 'cascade' })
      .notNull(),
  },
  (table) => [uniqueIndex('role_perm_unique_idx').on(table.roleId, table.permissionId)]
);

export const tenantMemberships = pgTable(
  'tenant_memberships',
  {
    id: serial('id').primaryKey(),
    tenantId: uuid('tenant_id')
      .references(() => tenants.id, { onDelete: 'cascade' })
      .notNull(),
    userUid: text('user_uid')
      .references(() => users.uid, { onDelete: 'cascade' })
      .notNull(),
    roleId: integer('role_id')
      .references(() => roles.id)
      .notNull(),
    status: text('status').notNull().default('active'), // 'active' | 'invited' | 'revoked'
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex('tenant_member_unique_idx').on(table.tenantId, table.userUid),
    index('tenant_member_user_idx').on(table.userUid),
  ]
);

export const platformModules = pgTable('platform_modules', {
  key: text('key').primaryKey(),
  name: text('name').notNull(),
  category: text('category').notNull(),
  description: text('description').notNull(),
  defaultEnabled: boolean('default_enabled').notNull().default(false),
  isCore: boolean('is_core').notNull().default(false),
  sortOrder: integer('sort_order').notNull().default(0),
});

export const tenantModules = pgTable(
  'tenant_modules',
  {
    id: serial('id').primaryKey(),
    tenantId: uuid('tenant_id')
      .references(() => tenants.id, { onDelete: 'cascade' })
      .notNull(),
    moduleKey: text('module_key')
      .references(() => platformModules.key, { onDelete: 'cascade' })
      .notNull(),
    enabled: boolean('enabled').notNull().default(false),
    config: jsonb('config').$type<Record<string, unknown>>().notNull().default({}),
    updatedAt: timestamp('updated_at').defaultNow().notNull(),
  },
  (table) => [uniqueIndex('tenant_module_unique_idx').on(table.tenantId, table.moduleKey)]
);

export const tenantDomains = pgTable(
  'tenant_domains',
  {
    id: serial('id').primaryKey(),
    tenantId: uuid('tenant_id')
      .references(() => tenants.id, { onDelete: 'cascade' })
      .notNull(),
    hostname: text('hostname').notNull().unique(),
    experienceType: text('experience_type').notNull().default('corporate'),
    verificationToken: text('verification_token').notNull(),
    verificationStatus: text('verification_status').notNull().default('pending'), // 'pending' | 'verified' | 'failed'
    sslStatus: text('ssl_status').notNull().default('not_provisioned'), // 'not_provisioned' | 'pending_infra' | 'active'
    isPrimary: boolean('is_primary').notNull().default(false),
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (table) => [index('tenant_domains_tenant_idx').on(table.tenantId)]
);

export const softwareProducts = pgTable('software_products', {
  id: serial('id').primaryKey(),
  slug: text('slug').notNull().unique(),
  name: text('name').notNull(),
  tagline: text('tagline').notNull(),
  taglineBn: text('tagline_bn').notNull(),
  category: text('category').notNull(),
  description: text('description').notNull(),
  descriptionBn: text('description_bn').notNull(),
  status: text('status').notNull().default('active'), // 'active' | 'configurable_slot'
  logoSlotUrl: text('logo_slot_url'),
  screenshotSlotUrl: text('screenshot_slot_url'),
  supportedDeploymentTypes: jsonb('supported_deployment_types')
    .$type<string[]>()
    .notNull()
    .default(['cloud', 'self_hosted']),
  basePricingBdt: integer('base_pricing_bdt').notNull().default(0),
  basePricingUsd: integer('base_pricing_usd').notNull().default(0),
  features: jsonb('features').$type<string[]>().notNull().default([]),
  modules: jsonb('modules').$type<string[]>().notNull().default([]),
  sortOrder: integer('sort_order').notNull().default(0),
  updatedAt: timestamp('updated_at').defaultNow().notNull(),
});

export const licensePlans = pgTable('license_plans', {
  id: serial('id').primaryKey(),
  productId: integer('product_id')
    .references(() => softwareProducts.id, { onDelete: 'cascade' })
    .notNull(),
  slug: text('slug').notNull().unique(),
  name: text('name').notNull(),
  licenseType: text('license_type').notNull(), // 'trial' | 'subscription' | 'annual' | 'lifetime' | 'custom'
  cloudInstallLimit: integer('cloud_install_limit').notNull().default(1),
  selfHostedInstallLimit: integer('self_hosted_install_limit').notNull().default(1),
  cloudDomainLimit: integer('cloud_domain_limit').notNull().default(1),
  selfHostedDomainLimit: integer('self_hosted_domain_limit').notNull().default(1),
  branchLimit: integer('branch_limit').notNull().default(1),
  offlineGraceDays: integer('offline_grace_days').notNull().default(30),
  updateEntitlementMonths: integer('update_entitlement_months').notNull().default(12),
  supportEntitlementMonths: integer('support_entitlement_months').notNull().default(12),
  priceBdt: integer('price_bdt').notNull().default(0),
  priceUsd: integer('price_usd').notNull().default(0),
  includedModules: jsonb('included_modules').$type<string[]>().notNull().default([]),
});

export const licensedCompanies = pgTable(
  'licensed_companies',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    companyCode: text('company_code').notNull().unique(),
    name: text('name').notNull(),
    legalName: text('legal_name'),
    primaryEmail: text('primary_email').notNull(),
    phone: text('phone'),
    countryCode: text('country_code').notNull().default('BD'),
    billingCurrency: text('billing_currency').notNull().default('BDT'),
    linkedTenantId: uuid('linked_tenant_id').references(() => tenants.id, {
      onDelete: 'set null',
    }),
    status: text('status').notNull().default('active'), // 'active' | 'suspended'
    createdAt: timestamp('created_at').defaultNow().notNull(),
    updatedAt: timestamp('updated_at').defaultNow().notNull(),
  },
  (table) => [uniqueIndex('licensed_companies_code_idx').on(table.companyCode)]
);

export const companyLicenses = pgTable(
  'company_licenses',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    licenseKey: text('license_key').notNull().unique(), // Masked display for newly issued keys; never used to leak secret keys
    licenseKeyHash: text('license_key_hash'),
    licenseKeyMasked: text('license_key_masked'),
    companyId: uuid('company_id').references(() => licensedCompanies.id, {
      onDelete: 'set null',
    }),
    companyName: text('company_name').notNull(),
    companyEmail: text('company_email').notNull(),
    linkedTenantId: uuid('linked_tenant_id').references(() => tenants.id, {
      onDelete: 'set null',
    }),
    productId: integer('product_id')
      .references(() => softwareProducts.id)
      .notNull(),
    planId: integer('plan_id')
      .references(() => licensePlans.id)
      .notNull(),
    licenseType: text('license_type').notNull(), // 'trial' | 'subscription' | 'annual' | 'lifetime' | 'custom'
    status: text('status').notNull().default('active'), // 'active' | 'suspended' | 'revoked' | 'expired'
    installationTypeSupport: text('installation_type_support').notNull().default('hybrid'), // 'cloud' | 'self_hosted' | 'hybrid'
    cloudInstallLimit: integer('cloud_install_limit').notNull().default(1),
    selfHostedInstallLimit: integer('self_hosted_install_limit').notNull().default(1),
    cloudDomainLimit: integer('cloud_domain_limit').notNull().default(1),
    selfHostedDomainLimit: integer('self_hosted_domain_limit').notNull().default(1),
    branchLimit: integer('branch_limit').notNull().default(1),
    offlineGraceDays: integer('offline_grace_days').notNull().default(30),
    issuedAt: timestamp('issued_at').defaultNow().notNull(),
    expiresAt: timestamp('expires_at'), // null for lifetime software usage
    updatesUntil: timestamp('updates_until'), // separate entitlement even for lifetime
    supportUntil: timestamp('support_until'), // separate entitlement even for lifetime
    lastRenewedAt: timestamp('last_renewed_at'),
    suspendedAt: timestamp('suspended_at'),
    suspendedReason: text('suspended_reason'),
    revokedAt: timestamp('revoked_at'),
    revokedReason: text('revoked_reason'),
    entitledModules: jsonb('entitled_modules').$type<string[]>().notNull().default([]),
    entitledAddons: jsonb('entitled_addons').$type<string[]>().notNull().default([]),
    notes: text('notes'),
  },
  (table) => [
    index('company_licenses_product_idx').on(table.productId),
    index('company_licenses_company_idx').on(table.companyId),
    index('company_licenses_key_hash_idx').on(table.licenseKeyHash),
  ]
);

export const companyBranches = pgTable(
  'company_branches',
  {
    id: serial('id').primaryKey(),
    licenseId: uuid('license_id')
      .references(() => companyLicenses.id, { onDelete: 'cascade' })
      .notNull(),
    companyId: uuid('company_id').references(() => licensedCompanies.id, {
      onDelete: 'set null',
    }),
    branchCode: text('branch_code').notNull(),
    branchName: text('branch_name').notNull(),
    city: text('city'),
    countryCode: text('country_code').notNull().default('BD'),
    status: text('status').notNull().default('active'), // 'active' | 'inactive'
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (table) => [uniqueIndex('company_branches_lic_code_idx').on(table.licenseId, table.branchCode)]
);

export const licenseInstallations = pgTable(
  'license_installations',
  {
    id: serial('id').primaryKey(),
    licenseId: uuid('license_id')
      .references(() => companyLicenses.id, { onDelete: 'cascade' })
      .notNull(),
    installationUuid: text('installation_uuid').notNull().unique(),
    installationType: text('installation_type').notNull(), // 'cloud' | 'self_hosted'
    domain: text('domain').notNull(),
    domainVerified: boolean('domain_verified').notNull().default(false),
    branchCode: text('branch_code').notNull().default('HQ'),
    branchName: text('branch_name').notNull().default('Headquarters'),
    appVersion: text('app_version').notNull().default('1.0.0'),
    environmentLabel: text('environment_label').notNull().default('production'),
    status: text('status').notNull().default('active'), // 'active' | 'pending_transfer' | 'revoked'
    revokedAt: timestamp('revoked_at'),
    revokedReason: text('revoked_reason'),
    lastValidatedAt: timestamp('last_validated_at').defaultNow().notNull(),
    lastTokenId: text('last_token_id'),
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (table) => [index('license_install_license_idx').on(table.licenseId)]
);

export const licenseDomains = pgTable(
  'license_domains',
  {
    id: serial('id').primaryKey(),
    licenseId: uuid('license_id')
      .references(() => companyLicenses.id, { onDelete: 'cascade' })
      .notNull(),
    installationId: integer('installation_id').references(() => licenseInstallations.id, {
      onDelete: 'set null',
    }),
    domain: text('domain').notNull(),
    deploymentType: text('deployment_type').notNull().default('self_hosted'), // 'cloud' | 'self_hosted'
    txtRecordName: text('txt_record_name').notNull(),
    verificationToken: text('verification_token').notNull(),
    verificationStatus: text('verification_status').notNull().default('pending'), // 'pending' | 'verified' | 'failed' | 'removed'
    approvalStatus: text('approval_status').notNull().default('pending'), // 'pending' | 'approved' | 'rejected' | 'removed'
    lastCheckedAt: timestamp('last_checked_at'),
    verifiedAt: timestamp('verified_at'),
    approvedByUid: text('approved_by_uid'),
    approvedAt: timestamp('approved_at'),
    removedAt: timestamp('removed_at'),
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (table) => [uniqueIndex('license_domains_lic_domain_idx').on(table.licenseId, table.domain)]
);

export const productModulesCatalog = pgTable(
  'product_modules_catalog',
  {
    id: serial('id').primaryKey(),
    productId: integer('product_id')
      .references(() => softwareProducts.id, { onDelete: 'cascade' })
      .notNull(),
    moduleKey: text('module_key').notNull(),
    name: text('name').notNull(),
    kind: text('kind').notNull().default('module'), // 'core' | 'module' | 'addon'
    description: text('description').notNull(),
    priceBdt: integer('price_bdt').notNull().default(0),
    priceUsd: integer('price_usd').notNull().default(0),
    defaultUpdateMonths: integer('default_update_months').notNull().default(12),
  },
  (table) => [uniqueIndex('prod_mod_catalog_unique_idx').on(table.productId, table.moduleKey)]
);

export const licenseEntitlements = pgTable(
  'license_entitlements',
  {
    id: serial('id').primaryKey(),
    licenseId: uuid('license_id')
      .references(() => companyLicenses.id, { onDelete: 'cascade' })
      .notNull(),
    itemKey: text('item_key').notNull(),
    itemName: text('item_name').notNull(),
    itemKind: text('item_kind').notNull(), // 'product' | 'module' | 'addon'
    isCore: boolean('is_core').notNull().default(false),
    status: text('status').notNull().default('active'), // 'active' | 'revoked' | 'expired'
    purchasedAt: timestamp('purchased_at').defaultNow().notNull(),
    expiresAt: timestamp('expires_at'),
    updatesUntil: timestamp('updates_until'),
    supportUntil: timestamp('support_until'),
    grantedByUid: text('granted_by_uid'),
    notes: text('notes'),
  },
  (table) => [
    uniqueIndex('license_entitlements_unique_idx').on(table.licenseId, table.itemKind, table.itemKey),
  ]
);

export const licenseHistoryEvents = pgTable(
  'license_history_events',
  {
    id: serial('id').primaryKey(),
    licenseId: uuid('license_id')
      .references(() => companyLicenses.id, { onDelete: 'cascade' })
      .notNull(),
    eventType: text('event_type').notNull(), // 'created' | 'activated' | 'renewed' | 'suspended' | 'revoked' | 'reinstated' | 'entitlement_added' | 'domain_approved' | 'transfer_approved' | etc.
    actorUid: text('actor_uid'),
    actorEmail: text('actor_email'),
    previousState: jsonb('previous_state').$type<Record<string, unknown>>().notNull().default({}),
    newState: jsonb('new_state').$type<Record<string, unknown>>().notNull().default({}),
    reason: text('reason'),
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (table) => [index('license_history_license_idx').on(table.licenseId)]
);

export const softwareReleases = pgTable(
  'software_releases',
  {
    id: serial('id').primaryKey(),
    productId: integer('product_id')
      .references(() => softwareProducts.id, { onDelete: 'cascade' })
      .notNull(),
    version: text('version').notNull(),
    channel: text('channel').notNull().default('stable'), // 'stable' | 'lts' | 'hotfix'
    checksumSha256: text('checksum_sha256').notNull(),
    minCompatibleVersion: text('min_compatible_version').notNull().default('1.0.0'),
    releaseNotes: text('release_notes').notNull(),
    approvalStatus: text('approval_status').notNull().default('pending'), // 'pending' | 'approved' | 'yanked'
    approvedByUid: text('approved_by_uid'),
    approvedAt: timestamp('approved_at'),
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (table) => [uniqueIndex('software_releases_prod_ver_idx').on(table.productId, table.version)]
);

export const installationUpdateLogs = pgTable(
  'installation_update_logs',
  {
    id: serial('id').primaryKey(),
    licenseId: uuid('license_id')
      .references(() => companyLicenses.id, { onDelete: 'cascade' })
      .notNull(),
    installationId: integer('installation_id')
      .references(() => licenseInstallations.id, { onDelete: 'cascade' })
      .notNull(),
    releaseId: integer('release_id').references(() => softwareReleases.id, {
      onDelete: 'set null',
    }),
    fromVersion: text('from_version').notNull(),
    toVersion: text('to_version').notNull(),
    checksumVerified: boolean('checksum_verified').notNull().default(false),
    outcome: text('outcome').notNull(), // 'allowed' | 'denied_updates_expired' | 'denied_incompatible' | 'denied_unapproved' | 'installed'
    details: jsonb('details').$type<Record<string, unknown>>().notNull().default({}),
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (table) => [index('install_update_logs_lic_idx').on(table.licenseId)]
);

export const licensingIdempotencyKeys = pgTable(
  'licensing_idempotency_keys',
  {
    id: serial('id').primaryKey(),
    idempotencyKey: text('idempotency_key').notNull(),
    scope: text('scope').notNull(),
    requestHash: text('request_hash').notNull(),
    statusCode: integer('status_code').notNull(),
    responseBody: jsonb('response_body').$type<Record<string, unknown>>().notNull(),
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (table) => [uniqueIndex('licensing_idemp_scope_key_idx').on(table.scope, table.idempotencyKey)]
);

export const licenseTransferRequests = pgTable('license_transfer_requests', {
  id: serial('id').primaryKey(),
  licenseId: uuid('license_id')
    .references(() => companyLicenses.id, { onDelete: 'cascade' })
    .notNull(),
  installationId: integer('installation_id').references(() => licenseInstallations.id, {
    onDelete: 'set null',
  }),
  requestType: text('request_type').notNull(), // 'domain_change' | 'ownership_transfer' | 'installation_transfer'
  requestedByEmail: text('requested_by_email').notNull(),
  currentValue: text('current_value').notNull(),
  requestedValue: text('requested_value').notNull(),
  reason: text('reason').notNull(),
  status: text('status').notNull().default('pending'), // 'pending' | 'approved' | 'rejected'
  reviewedByUid: text('reviewed_by_uid'),
  reviewedAt: timestamp('reviewed_at'),
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

export const licenseValidationLogs = pgTable(
  'license_validation_logs',
  {
    id: serial('id').primaryKey(),
    licenseId: uuid('license_id')
      .references(() => companyLicenses.id, { onDelete: 'cascade' })
      .notNull(),
    installationUuid: text('installation_uuid').notNull(),
    eventType: text('event_type').notNull(), // 'activate' | 'validate' | 'refresh' | 'revoke' | 'transfer_approved'
    outcome: text('outcome').notNull(), // 'allowed' | 'denied' | 'grace_restricted'
    ipAddress: text('ip_address'),
    details: jsonb('details').$type<Record<string, unknown>>().notNull().default({}),
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (table) => [index('license_val_logs_license_idx').on(table.licenseId)]
);

export const auditLogs = pgTable(
  'audit_logs',
  {
    id: serial('id').primaryKey(),
    actorUid: text('actor_uid'),
    actorEmail: text('actor_email'),
    tenantId: uuid('tenant_id').references(() => tenants.id, { onDelete: 'set null' }),
    action: text('action').notNull(),
    resourceType: text('resource_type').notNull(),
    resourceId: text('resource_id'),
    metadata: jsonb('metadata').$type<Record<string, unknown>>().notNull().default({}),
    createdAt: timestamp('created_at').defaultNow().notNull(),
  },
  (table) => [index('audit_logs_tenant_idx').on(table.tenantId)]
);

export const samgroveInquiries = pgTable('samgrove_inquiries', {
  id: serial('id').primaryKey(),
  tenantId: uuid('tenant_id')
    .references(() => tenants.id, { onDelete: 'cascade' })
    .notNull(),
  fullName: text('full_name').notNull(),
  companyName: text('company_name').notNull(),
  email: text('email').notNull(),
  countryCode: text('country_code').notNull().default('BD'),
  productSlug: text('product_slug').notNull(),
  deploymentPreference: text('deployment_preference').notNull().default('cloud'),
  message: text('message').notNull(),
  status: text('status').notNull().default('new'), // 'new' | 'qualified' | 'licensed' | 'archived'
  createdAt: timestamp('created_at').defaultNow().notNull(),
});

// Drizzle Relations
export const tenantsRelations = relations(tenants, ({ many }) => ({
  memberships: many(tenantMemberships),
  modules: many(tenantModules),
  domains: many(tenantDomains),
}));

export const tenantMembershipsRelations = relations(tenantMemberships, ({ one }) => ({
  tenant: one(tenants, { fields: [tenantMemberships.tenantId], references: [tenants.id] }),
  user: one(users, { fields: [tenantMemberships.userUid], references: [users.uid] }),
  role: one(roles, { fields: [tenantMemberships.roleId], references: [roles.id] }),
}));

export const companyLicensesRelations = relations(companyLicenses, ({ one, many }) => ({
  company: one(licensedCompanies, {
    fields: [companyLicenses.companyId],
    references: [licensedCompanies.id],
  }),
  product: one(softwareProducts, {
    fields: [companyLicenses.productId],
    references: [softwareProducts.id],
  }),
  plan: one(licensePlans, {
    fields: [companyLicenses.planId],
    references: [licensePlans.id],
  }),
  branches: many(companyBranches),
  installations: many(licenseInstallations),
  domains: many(licenseDomains),
  entitlements: many(licenseEntitlements),
  historyEvents: many(licenseHistoryEvents),
  validationLogs: many(licenseValidationLogs),
  transferRequests: many(licenseTransferRequests),
}));
