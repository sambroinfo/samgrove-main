import crypto from 'node:crypto';
import { and, eq, sql } from 'drizzle-orm';
import { isSignedRlsEnforced, withTenantDb, type WithTenantDbOptions } from '../db/tenantDb.ts';
import {
  companyBranches,
  companyLicenses,
  licenseDomains,
  licenseEntitlements,
  licenseHistoryEvents,
  licenseInstallations,
  licensePlans,
  licenseTransferRequests,
  licenseValidationLogs,
  licensedCompanies,
  permissions,
  platformIdentities,
  platformModules,
  productModulesCatalog,
  rolePermissions,
  roles,
  softwareProducts,
  softwareReleases,
  tenantDomains,
  tenantModules,
  tenants,
} from '../db/schema.ts';
import { maskLicenseKey } from '../domain/licensingRules.ts';
import { hashLicenseKey } from './licensingSecurity.ts';

const PLATFORM_MODULE_CATALOG = [
  { key: 'company_org', name: 'Company & Organization', category: 'Core', defaultEnabled: true, isCore: true },
  { key: 'product_catalog', name: 'Product & Service Catalog', category: 'Core', defaultEnabled: true, isCore: true },
  { key: 'physical_commerce', name: 'Physical Product Commerce', category: 'Commerce', defaultEnabled: true, isCore: false },
  { key: 'digital_commerce', name: 'Digital Product Commerce', category: 'Commerce', defaultEnabled: true, isCore: false },
  { key: 'saas_sales', name: 'SaaS Product Sales', category: 'Commerce', defaultEnabled: true, isCore: false },
  { key: 'multi_vendor', name: 'Multi-Vendor Marketplace', category: 'Commerce', defaultEnabled: false, isCore: false },
  { key: 'reseller_dropship', name: 'Reseller & Dropshipping', category: 'Commerce', defaultEnabled: false, isCore: false },
  { key: 'print_on_demand', name: 'Print-on-Demand', category: 'Commerce', defaultEnabled: false, isCore: false },
  { key: 'inventory_warehouse', name: 'Inventory & Warehouse', category: 'Operations', defaultEnabled: true, isCore: false },
  { key: 'orders_fulfillment', name: 'Orders & Fulfillment', category: 'Operations', defaultEnabled: true, isCore: false },
  { key: 'payment_management', name: 'Payment Management', category: 'Finance', defaultEnabled: true, isCore: false },
  { key: 'courier_shipping', name: 'Courier & Shipping', category: 'Operations', defaultEnabled: true, isCore: false },
  { key: 'customer_management', name: 'Customer Management', category: 'CRM', defaultEnabled: true, isCore: false },
  { key: 'crm_pipeline', name: 'CRM & Lead Pipeline', category: 'CRM', defaultEnabled: true, isCore: false },
  { key: 'hrm_employees', name: 'HRM & Employee Management', category: 'Operations', defaultEnabled: false, isCore: false },
  { key: 'finance_accounting', name: 'Finance & Accounting', category: 'Finance', defaultEnabled: true, isCore: false },
  { key: 'subscription_management', name: 'Subscription Management', category: 'Finance', defaultEnabled: true, isCore: false },
  { key: 'product_licensing', name: 'Product Licensing', category: 'Licensing', defaultEnabled: true, isCore: true },
  { key: 'affiliate_management', name: 'Affiliate Management', category: 'Growth', defaultEnabled: false, isCore: false },
  { key: 'marketing_campaigns', name: 'Marketing & Campaigns', category: 'Growth', defaultEnabled: false, isCore: false },
  { key: 'ai_automation', name: 'AI Automation', category: 'Intelligence', defaultEnabled: false, isCore: false },
  { key: 'support_helpdesk', name: 'Customer Support & Helpdesk', category: 'CRM', defaultEnabled: true, isCore: false },
  { key: 'voice_callcenter', name: 'Voice & Call-Center Ops', category: 'CRM', defaultEnabled: false, isCore: false },
  { key: 'notifications_comm', name: 'Notifications & Communication', category: 'Core', defaultEnabled: true, isCore: false },
  { key: 'analytics_reporting', name: 'Analytics & Reporting', category: 'Intelligence', defaultEnabled: true, isCore: false },
  { key: 'cms_pagebuilder', name: 'CMS & Page Builder', category: 'Experience', defaultEnabled: true, isCore: false },
  { key: 'seo_management', name: 'SEO Management', category: 'Experience', defaultEnabled: true, isCore: false },
  { key: 'theme_domain', name: 'Theme & Domain Management', category: 'Experience', defaultEnabled: true, isCore: true },
  { key: 'integration_directory', name: 'Integration Directory', category: 'Core', defaultEnabled: true, isCore: false },
  { key: 'security_audit', name: 'Security & Audit Management', category: 'Core', defaultEnabled: true, isCore: true },
];

const INITIAL_PRODUCTS = [
  {
    slug: 'campus-suite',
    name: 'Campus Suite',
    tagline: 'Education Management',
    taglineBn: 'শিক্ষা প্রতিষ্ঠান ব্যবস্থাপনা',
    category: 'Education SaaS',
    description:
      'End-to-end academic, admissions, attendance, examination, tuition billing, and guardian portal suite engineered for schools, colleges, and multi-campus universities in Bangladesh and globally.',
    descriptionBn:
      'স্কুল, কলেজ ও মাল্টি-ক্যাম্পাস বিশ্ববিদ্যালয়ের জন্য ভর্তি, উপস্থিতি, পরীক্ষা, টিউশন বিলিং এবং অভিভাবক পোর্টালসহ সম্পূর্ণ শিক্ষা ব্যবস্থাপনা সফটওয়্যার।',
    basePricingBdt: 15000,
    basePricingUsd: 149,
    features: [
      'Multi-campus academic calendar, class & section orchestration',
      'Automated fee invoicing with local MFS & card reconciliation slots',
      'Guardian, faculty, and student role-isolated portals',
      'Bangla & English transcript, certificate, and report generation',
    ],
    modules: ['company_org', 'crm_pipeline', 'finance_accounting', 'notifications_comm', 'analytics_reporting'],
    sortOrder: 1,
  },
  {
    slug: 'bohor',
    name: 'Bohor',
    tagline: 'Fleet and Office Transport Management',
    taglineBn: 'ফ্লিট ও অফিস ট্রান্সপোর্ট ব্যবস্থাপনা',
    category: 'Logistics & Mobility',
    description:
      'Operational command platform for corporate employee shuttles, commercial vehicle fleets, driver dispatch, fuel/maintenance ledgers, route scheduling, and branch transport compliance.',
    descriptionBn:
      'কর্পোরেট অফিস শাটল, বাণিজ্যিক যানবাহন ফ্লিট, ড্রাইভার ডিসপ্যাচ, জ্বালানি ও মেইনটেন্যান্স হিসাব এবং রুট সিডিউলিংয়ের জন্য সমন্বিত প্ল্যাটফর্ম।',
    basePricingBdt: 18000,
    basePricingUsd: 179,
    features: [
      'Vehicle registry, fitness/insurance expiry alerts, and driver rosters',
      'Daily trip dispatch, route optimization, and passenger manifests',
      'Fuel consumption, toll, and workshop expense accounting',
      'Multi-branch fleet allocation under centralized company licensing',
    ],
    modules: ['company_org', 'hrm_employees', 'finance_accounting', 'courier_shipping', 'analytics_reporting'],
    sortOrder: 2,
  },
  {
    slug: 'sebakit',
    name: 'Sebakit',
    tagline: 'Clinic and Healthcare Management',
    taglineBn: 'ক্লিনিক ও হেলথকেয়ার ব্যবস্থাপনা',
    category: 'Healthcare SaaS',
    description:
      'Clinical workflow platform covering patient registration, doctor appointments, digital prescriptions, diagnostic lab routing, pharmacy inventory, and multi-branch clinic billing.',
    descriptionBn:
      'রোগী নিবন্ধন, চিকিৎসক অ্যাপয়েন্টমেন্ট, ডিজিটাল প্রেসক্রিপশন, ডায়াগনস্টিক ল্যাব, ফার্মেসি ইনভেন্টরি এবং মাল্টি-ব্রাঞ্চ ক্লিনিক বিলিং সিস্টেম।',
    basePricingBdt: 20000,
    basePricingUsd: 199,
    features: [
      'OPD queue orchestration and specialist chamber scheduling',
      'Integrated diagnostic test tracking and structured lab reports',
      'Pharmacy batch/expiry inventory with automated reorder thresholds',
      'Strict tenant & branch access control for clinical patient records',
    ],
    modules: ['company_org', 'customer_management', 'inventory_warehouse', 'finance_accounting', 'security_audit'],
    sortOrder: 3,
  },
  {
    slug: 'bikribolt',
    name: 'BikriBolt',
    tagline: 'eCommerce Management',
    taglineBn: 'ই-কমার্স ব্যবস্থাপনা',
    category: 'Commerce & Retail',
    description:
      'High-throughput physical and digital commerce engine built for multi-branch retail, multi-vendor storefronts, warehouse stock, courier booking, reseller pipelines, and central SAMGROVE licensing.',
    descriptionBn:
      'ফিজিক্যাল ও ডিজিটাল পণ্য, মাল্টি-ভেন্ডর স্টোরফ্রন্ট, ওয়্যারহাউস ইনভেন্টরি, কুরিয়ার বুকিং এবং রিসেলার অপারেশনের জন্য উচ্চ-ক্ষমতাসম্পন্ন ই-কমার্স প্ল্যাটফর্ম।',
    basePricingBdt: 12000,
    basePricingUsd: 119,
    features: [
      'Unified physical, digital, and multi-vendor storefront architecture',
      'Multi-warehouse inventory, order routing, and return workflows',
      'Bangladesh & international currency pricing with Bangla/English storefronts',
      'Cryptographically signed SAMGROVE Cloud & Self-Hosted licensing support',
    ],
    modules: [
      'physical_commerce',
      'digital_commerce',
      'multi_vendor',
      'inventory_warehouse',
      'orders_fulfillment',
      'courier_shipping',
      'theme_domain',
    ],
    sortOrder: 4,
  },
];

let seedPromise: Promise<void> | null = null;

async function assertPlatformSeedReady(): Promise<void> {
  await withTenantDb(
    { mode: 'auth_lookup', userUid: 'samgrove-seed-readiness' },
    async (db) => {
      const [identity] = await db.select().from(platformIdentities).limit(1);
      const modules = await db.select({ key: platformModules.key }).from(platformModules);
      const [primaryTenant] = await db
        .select({ id: tenants.id })
        .from(tenants)
        .where(eq(tenants.slug, 'samgrove-primary'))
        .limit(1);
      const roleRows = await db.select({ id: roles.id }).from(roles).limit(1);
      const permissionRows = await db.select({ id: permissions.id }).from(permissions).limit(1);
      const productRows = await db.select({ id: softwareProducts.id }).from(softwareProducts).limit(1);
      const planRows = await db.select({ id: licensePlans.id }).from(licensePlans).limit(1);
      const catalogRows = await db.select({ productId: productModulesCatalog.productId }).from(productModulesCatalog).limit(1);

      if (
        !identity ||
        modules.length < PLATFORM_MODULE_CATALOG.length ||
        !primaryTenant ||
        roleRows.length === 0 ||
        permissionRows.length === 0 ||
        productRows.length === 0 ||
        planRows.length === 0 ||
        catalogRows.length === 0
      ) {
        throw new Error(
          'Platform seed data is missing or incomplete. Run the approved administrative bootstrap before serving API traffic.'
        );
      }
    }
  );
}

export function ensurePlatformSeeded(options?: WithTenantDbOptions): Promise<void> {
  if (!seedPromise) {
    const bootstrap = options?.executor || !isSignedRlsEnforced()
      ? runSeed(options)
      : assertPlatformSeedReady();
    seedPromise = bootstrap.catch((err) => {
      seedPromise = null;
      throw err;
    });
  }
  return seedPromise;
}

export async function runSeed(dbOptions?: WithTenantDbOptions): Promise<void> {
  if (isSignedRlsEnforced() && !dbOptions?.executor) {
    throw new Error(
      'Refusing to seed through the RLS runtime connection. Supply an approved administrative executor for one-time bootstrap.'
    );
  }

  return withTenantDb(
    { mode: 'system_seed', isPlatformOwner: true, userUid: 'system-seed' },
    async (db) => {
      await db.execute(sql`SELECT pg_advisory_xact_lock(1936156741, 1)`);
  // 1. Platform Identity
  const existingIdentity = await db.select().from(platformIdentities).limit(1);
  if (existingIdentity.length === 0) {
    await db.insert(platformIdentities).values({
      brandName: 'SAMGROVE',
      parentCompany: 'SR Tech & Communication',
      attributionText: 'SAMGROVE — A Technology Brand of SR Tech & Communication.',
      primaryMarket: 'BD',
      defaultCurrency: 'BDT',
      supportedLocales: ['en', 'bn'],
      supportedCurrencies: ['BDT', 'USD'],
    });
  }

  // 2. Platform Modules (30 modules) — check first so already-seeded DBs avoid unnecessary writes
  const existingModules = await db.select({ key: platformModules.key }).from(platformModules);
  const existingModuleKeys = new Set(existingModules.map((m) => m.key));
  const missingModules = PLATFORM_MODULE_CATALOG.map((mod, i) => ({
    key: mod.key,
    name: mod.name,
    category: mod.category,
    description: `${mod.name} capability module in the SAMGROVE modular business ecosystem.`,
    defaultEnabled: mod.defaultEnabled,
    isCore: mod.isCore,
    sortOrder: i + 1,
  })).filter((m) => !existingModuleKeys.has(m.key));
  if (missingModules.length > 0) {
    await db.insert(platformModules).values(missingModules).onConflictDoNothing({ target: platformModules.key });
  }

  // 3. Roles & Permissions — SELECT-first so samgrove_app_runtime (SELECT-only on RBAC tables) never attempts INSERT
  const roleSeeds = [
    {
      slug: 'platform_owner',
      name: 'Platform Owner',
      scope: 'platform',
      description: 'Global SAMGROVE owner with full infrastructure, tenant, and licensing authority.',
    },
    {
      slug: 'licensing_officer',
      name: 'Licensing Officer',
      scope: 'licensing',
      description: 'Authorized to issue, suspend, revoke, and approve transfers in Central Licensing Authority.',
    },
    {
      slug: 'tenant_admin',
      name: 'Tenant Administrator',
      scope: 'tenant',
      description: 'Full administrative control within an isolated company tenant.',
    },
    {
      slug: 'tenant_operator',
      name: 'Tenant Operator',
      scope: 'tenant',
      description: 'Operational staff managing orders, products, and CRM within a single tenant.',
    },
    {
      slug: 'tenant_viewer',
      name: 'Tenant Viewer',
      scope: 'tenant',
      description: 'Read-only access to reports and dashboards within an assigned tenant.',
    },
  ];

  const existingRoleSlugs = new Set((await db.select({ slug: roles.slug }).from(roles)).map((r) => r.slug));
  const missingRoles = roleSeeds.filter((r) => !existingRoleSlugs.has(r.slug));
  if (missingRoles.length > 0) {
    await db.insert(roles).values(missingRoles).onConflictDoNothing({ target: roles.slug });
  }

  const permSeeds = [
    { key: 'platform:*', moduleKey: 'company_org', description: 'Full global platform control' },
    { key: 'tenant:read', moduleKey: 'company_org', description: 'View tenant dashboard and settings' },
    { key: 'tenant:write', moduleKey: 'company_org', description: 'Modify tenant configuration and operations' },
    { key: 'modules:manage', moduleKey: 'company_org', description: 'Enable or configure tenant modules' },
    { key: 'domains:manage', moduleKey: 'theme_domain', description: 'Configure domains and theme settings' },
    { key: 'licensing:read', moduleKey: 'product_licensing', description: 'Inspect licenses and installations' },
    { key: 'licensing:manage', moduleKey: 'product_licensing', description: 'Issue, revoke, and approve license transfers' },
  ];

  const existingPermKeys = new Set(
    (await db.select({ key: permissions.key }).from(permissions)).map((p) => p.key)
  );
  const missingPerms = permSeeds.filter((p) => !existingPermKeys.has(p.key));
  if (missingPerms.length > 0) {
    await db.insert(permissions).values(missingPerms).onConflictDoNothing({ target: permissions.key });
  }

  const allRoles = await db.select().from(roles);
  const allPerms = await db.select().from(permissions);
  const roleBySlug = new Map(allRoles.map((r) => [r.slug, r]));
  const permByKey = new Map(allPerms.map((p) => [p.key, p]));

  const existingRolePermPairs = new Set(
    (
      await db
        .select({ roleId: rolePermissions.roleId, permissionId: rolePermissions.permissionId })
        .from(rolePermissions)
    ).map((rp) => `${rp.roleId}:${rp.permissionId}`)
  );

  const rolePermMap: Record<string, string[]> = {
    platform_owner: allPerms.map((p) => p.key),
    licensing_officer: ['licensing:read', 'licensing:manage'],
    tenant_admin: ['tenant:read', 'tenant:write', 'modules:manage', 'domains:manage'],
    tenant_operator: ['tenant:read', 'tenant:write'],
    tenant_viewer: ['tenant:read'],
  };

  const missingRolePerms: { roleId: number; permissionId: number }[] = [];
  for (const [roleSlug, keys] of Object.entries(rolePermMap)) {
    const role = roleBySlug.get(roleSlug);
    if (!role) continue;
    for (const k of keys) {
      const perm = permByKey.get(k);
      if (!perm) continue;
      if (!existingRolePermPairs.has(`${role.id}:${perm.id}`)) {
        missingRolePerms.push({ roleId: role.id, permissionId: perm.id });
      }
    }
  }
  if (missingRolePerms.length > 0) {
    await db.insert(rolePermissions).values(missingRolePerms).onConflictDoNothing();
  }

  // 4. Primary SAMGROVE Tenant + Sample Isolated External Tenant
  const existingPrimary = await db
    .select()
    .from(tenants)
    .where(eq(tenants.slug, 'samgrove-primary'))
    .limit(1);

  let primaryTenantId: string;
  if (existingPrimary.length === 0) {
    const inserted = await db
      .insert(tenants)
      .values({
        slug: 'samgrove-primary',
        name: 'SAMGROVE Operations',
        tenantType: 'primary',
        status: 'active',
        countryCode: 'BD',
        currency: 'BDT',
        defaultLocale: 'en',
        isolationMode: 'shared_rls',
        contactEmail: 'operations@samgrove.com',
        themeConfig: {
          mode: 'dark',
          accentPrimary: '#3B82F6',
          accentSecondary: '#8B5CF6',
          storefrontExperience: 'corporate',
          headerNavigation: [
            { label: 'Ecosystem', href: '/#ecosystem' },
            { label: 'Products', href: '/products' },
            { label: 'Licensing', href: '/licensing' },
            { label: 'Architecture', href: '/architecture' },
          ],
        },
      })
      .returning();
    primaryTenantId = inserted[0].id;
  } else {
    primaryTenantId = existingPrimary[0].id;
  }

  const existingExternal = await db
    .select()
    .from(tenants)
    .where(eq(tenants.slug, 'padma-commerce-bd'))
    .limit(1);

  let externalTenantId: string;
  if (existingExternal.length === 0) {
    const inserted = await db
      .insert(tenants)
      .values({
        slug: 'padma-commerce-bd',
        name: 'Padma Retail Group Ltd.',
        tenantType: 'external',
        status: 'active',
        countryCode: 'BD',
        currency: 'BDT',
        defaultLocale: 'bn',
        isolationMode: 'shared_rls',
        contactEmail: 'admin@padmaretail.example',
        themeConfig: {
          mode: 'dark',
          accentPrimary: '#10B981',
          accentSecondary: '#3B82F6',
          storefrontExperience: 'commerce',
          headerNavigation: [
            { label: 'Storefront', href: '/shop' },
            { label: 'Catalog', href: '/catalog' },
          ],
        },
      })
      .returning();
    externalTenantId = inserted[0].id;
  } else {
    externalTenantId = existingExternal[0].id;
  }

  // Initialize tenant modules for primary tenant
  const existingPrimaryMods = new Set(
    (
      await db
        .select({ moduleKey: tenantModules.moduleKey })
        .from(tenantModules)
        .where(eq(tenantModules.tenantId, primaryTenantId))
    ).map((m) => m.moduleKey)
  );
  const missingPrimaryMods = PLATFORM_MODULE_CATALOG.filter(
    (mod) => !existingPrimaryMods.has(mod.key)
  ).map((mod) => ({
    tenantId: primaryTenantId,
    moduleKey: mod.key,
    enabled: mod.defaultEnabled,
    config: {},
  }));
  if (missingPrimaryMods.length > 0) {
    await db.insert(tenantModules).values(missingPrimaryMods).onConflictDoNothing();
  }

  // Seed configurable domains (honest pending/not_provisioned states!)
  const domainSeeds = [
    {
      tenantId: primaryTenantId,
      hostname: 'samgrove.com',
      experienceType: 'corporate',
      verificationToken: 'samgrove-txt-verify-primary-01',
      verificationStatus: 'pending',
      sslStatus: 'not_provisioned',
      isPrimary: true,
    },
    {
      tenantId: primaryTenantId,
      hostname: 'software.samgrove.com',
      experienceType: 'saas_store',
      verificationToken: 'samgrove-txt-verify-software-02',
      verificationStatus: 'pending',
      sslStatus: 'not_provisioned',
      isPrimary: false,
    },
    {
      tenantId: primaryTenantId,
      hostname: 'shop.samgrove.com',
      experienceType: 'commerce',
      verificationToken: 'samgrove-txt-verify-shop-03',
      verificationStatus: 'pending',
      sslStatus: 'not_provisioned',
      isPrimary: false,
    },
    {
      tenantId: primaryTenantId,
      hostname: 'digital.samgrove.com',
      experienceType: 'digital_market',
      verificationToken: 'samgrove-txt-verify-digital-04',
      verificationStatus: 'pending',
      sslStatus: 'not_provisioned',
      isPrimary: false,
    },
    {
      tenantId: primaryTenantId,
      hostname: 'market.samgrove.com',
      experienceType: 'marketplace',
      verificationToken: 'samgrove-txt-verify-market-05',
      verificationStatus: 'pending',
      sslStatus: 'not_provisioned',
      isPrimary: false,
    },
    {
      tenantId: externalTenantId,
      hostname: 'shop.padmaretail.example',
      experienceType: 'commerce',
      verificationToken: 'samgrove-txt-verify-padma-01',
      verificationStatus: 'pending',
      sslStatus: 'not_provisioned',
      isPrimary: true,
    },
  ];

  const existingHostnames = new Set(
    (await db.select({ hostname: tenantDomains.hostname }).from(tenantDomains)).map(
      (d) => d.hostname
    )
  );
  const missingDomains = domainSeeds.filter((d) => !existingHostnames.has(d.hostname));
  if (missingDomains.length > 0) {
    await db
      .insert(tenantDomains)
      .values(missingDomains)
      .onConflictDoNothing({ target: tenantDomains.hostname });
  }

  // 5. Software Product Catalog & License Plans
  const existingProductSlugs = new Set(
    (await db.select({ slug: softwareProducts.slug }).from(softwareProducts)).map((p) => p.slug)
  );
  const missingProducts = INITIAL_PRODUCTS.filter((p) => !existingProductSlugs.has(p.slug));
  if (missingProducts.length > 0) {
    await db
      .insert(softwareProducts)
      .values(missingProducts)
      .onConflictDoNothing({ target: softwareProducts.slug });
  }

  const products = await db.select().from(softwareProducts);
  const bikribolt = products.find((p) => p.slug === 'bikribolt');

  const existingPlanSlugs = new Set(
    (await db.select({ slug: licensePlans.slug }).from(licensePlans)).map((p) => p.slug)
  );
  const existingCatalogKeys = new Set(
    (
      await db
        .select({
          productId: productModulesCatalog.productId,
          moduleKey: productModulesCatalog.moduleKey,
        })
        .from(productModulesCatalog)
    ).map((c) => `${c.productId}:${c.moduleKey}`)
  );

  for (const prod of products) {
    const planSeeds = [
      {
        productId: prod.id,
        slug: `${prod.slug}-trial`,
        name: `${prod.name} 14-Day Trial`,
        licenseType: 'trial',
        cloudInstallLimit: 1,
        selfHostedInstallLimit: 0,
        cloudDomainLimit: 1,
        selfHostedDomainLimit: 0,
        branchLimit: 1,
        offlineGraceDays: 7,
        updateEntitlementMonths: 1,
        supportEntitlementMonths: 1,
        priceBdt: 0,
        priceUsd: 0,
        includedModules: prod.modules,
      },
      {
        productId: prod.id,
        slug: `${prod.slug}-subscription`,
        name: `${prod.name} Monthly Subscription`,
        licenseType: 'subscription',
        cloudInstallLimit: 1,
        selfHostedInstallLimit: 1,
        cloudDomainLimit: 1,
        selfHostedDomainLimit: 1,
        branchLimit: 3,
        offlineGraceDays: 30,
        updateEntitlementMonths: 1,
        supportEntitlementMonths: 1,
        priceBdt: prod.basePricingBdt,
        priceUsd: prod.basePricingUsd,
        includedModules: prod.modules,
      },
      {
        productId: prod.id,
        slug: `${prod.slug}-annual`,
        name: `${prod.name} Annual Hybrid`,
        licenseType: 'annual',
        cloudInstallLimit: 2,
        selfHostedInstallLimit: 1,
        cloudDomainLimit: 2,
        selfHostedDomainLimit: 1,
        branchLimit: 5,
        offlineGraceDays: 30,
        updateEntitlementMonths: 12,
        supportEntitlementMonths: 12,
        priceBdt: prod.basePricingBdt * 10,
        priceUsd: prod.basePricingUsd * 10,
        includedModules: prod.modules,
      },
      {
        productId: prod.id,
        slug: `${prod.slug}-lifetime`,
        name: `${prod.name} Lifetime Core`,
        licenseType: 'lifetime',
        cloudInstallLimit: 1,
        selfHostedInstallLimit: 2,
        cloudDomainLimit: 1,
        selfHostedDomainLimit: 2,
        branchLimit: 10,
        offlineGraceDays: 30,
        updateEntitlementMonths: 12,
        supportEntitlementMonths: 12,
        priceBdt: prod.basePricingBdt * 28,
        priceUsd: prod.basePricingUsd * 28,
        includedModules: prod.modules,
      },
      {
        productId: prod.id,
        slug: `${prod.slug}-custom`,
        name: `${prod.name} Custom Enterprise`,
        licenseType: 'custom',
        cloudInstallLimit: 4,
        selfHostedInstallLimit: 4,
        cloudDomainLimit: 4,
        selfHostedDomainLimit: 4,
        branchLimit: 25,
        offlineGraceDays: 30,
        updateEntitlementMonths: 24,
        supportEntitlementMonths: 24,
        priceBdt: prod.basePricingBdt * 40,
        priceUsd: prod.basePricingUsd * 40,
        includedModules: prod.modules,
      },
    ];

    const missingPlans = planSeeds.filter((p) => !existingPlanSlugs.has(p.slug));
    if (missingPlans.length > 0) {
      await db
        .insert(licensePlans)
        .values(missingPlans)
        .onConflictDoNothing({ target: licensePlans.slug });
    }

    // Seed per-product core modules, optional modules, and add-ons catalog
    const catalogSeeds = [
      {
        productId: prod.id,
        moduleKey: 'company_org',
        name: `${prod.name} Core Organization & Access`,
        kind: 'core',
        description: 'Base multi-branch & RBAC workspace required for product operation.',
        priceBdt: 0,
        priceUsd: 0,
        defaultUpdateMonths: 12,
      },
      ...prod.modules
        .filter((m) => m !== 'company_org')
        .map((modKey) => ({
          productId: prod.id,
          moduleKey: modKey,
          name: modKey.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase()),
          kind: 'module',
          description: `Licensed operational module "${modKey}" for ${prod.name}.`,
          priceBdt: 2500,
          priceUsd: 25,
          defaultUpdateMonths: 12,
        })),
      {
        productId: prod.id,
        moduleKey: 'multi_warehouse_sync',
        name: 'Multi-Warehouse Stock Synchronization Add-on',
        kind: 'addon',
        description: 'Real-time distributed inventory sync across branches & self-hosted nodes.',
        priceBdt: 4000,
        priceUsd: 39,
        defaultUpdateMonths: 12,
      },
      {
        productId: prod.id,
        moduleKey: 'bangla_invoice_pack',
        name: 'Bangla VAT & Bilingual Compliance Pack',
        kind: 'addon',
        description: 'NBR-formatted bilingual receipts, Mushak templates, and localized exports.',
        priceBdt: 2000,
        priceUsd: 19,
        defaultUpdateMonths: 12,
      },
      {
        productId: prod.id,
        moduleKey: 'ai_copilot_addon',
        name: 'AI Automation & Anomaly Copilot Add-on',
        kind: 'addon',
        description: 'Separately licensed AI workflow automation and predictive alerts.',
        priceBdt: 6500,
        priceUsd: 65,
        defaultUpdateMonths: 12,
      },
    ];

    const missingCatalog = catalogSeeds.filter(
      (item) => !existingCatalogKeys.has(`${item.productId}:${item.moduleKey}`)
    );
    if (missingCatalog.length > 0) {
      await db.insert(productModulesCatalog).values(missingCatalog).onConflictDoNothing();
    }
  }

  // 5b. Seed Independent Customer Company Registry (separate from platform tenants)
  const companySeeds = [
    {
      companyCode: 'PADMA-RETAIL-BD',
      name: 'Padma Retail Group Ltd.',
      legalName: 'Padma Retail & Distribution Limited',
      primaryEmail: 'licensing@padmaretail.example',
      phone: '+880-1700-000101',
      countryCode: 'BD',
      billingCurrency: 'BDT',
      linkedTenantId: externalTenantId,
      status: 'active',
    },
    {
      companyCode: 'MEGHNA-EDU-BD',
      name: 'Meghna National Academy',
      legalName: 'Meghna Educational Trust',
      primaryEmail: 'registrar@meghnaedu.example',
      phone: '+880-1700-000202',
      countryCode: 'BD',
      billingCurrency: 'BDT',
      linkedTenantId: null, // Independent self-hosted customer with no platform tenant
      status: 'active',
    },
  ];
  const existingCompanyCodes = new Set(
    (await db.select({ companyCode: licensedCompanies.companyCode }).from(licensedCompanies)).map(
      (c) => c.companyCode
    )
  );
  const missingCompanies = companySeeds.filter((co) => !existingCompanyCodes.has(co.companyCode));
  if (missingCompanies.length > 0) {
    await db
      .insert(licensedCompanies)
      .values(missingCompanies)
      .onConflictDoNothing({ target: licensedCompanies.companyCode });
  }

  const [padmaCompany] = await db
    .select()
    .from(licensedCompanies)
    .where(eq(licensedCompanies.companyCode, 'PADMA-RETAIL-BD'))
    .limit(1);

  // 5c. Seed Software Releases with SHA-256 Checksums & Compatibility Minimums
  if (bikribolt) {
    const releaseSeeds = [
      {
        productId: bikribolt.id,
        version: '2.1.0',
        channel: 'stable',
        checksumSha256: crypto
          .createHash('sha256')
          .update('samgrove-bikribolt-release-2.1.0')
          .digest('hex'),
        minCompatibleVersion: '1.0.0',
        releaseNotes: 'BikriBolt 2.1.0 Stable: Multi-branch POS hardening & Bangla invoice VAT updates.',
        approvalStatus: 'approved',
        approvedByUid: 'samgrove-release-board',
        approvedAt: new Date(),
      },
      {
        productId: bikribolt.id,
        version: '2.2.0-rc1',
        channel: 'stable',
        checksumSha256: crypto
          .createHash('sha256')
          .update('samgrove-bikribolt-release-2.2.0-rc1')
          .digest('hex'),
        minCompatibleVersion: '2.0.0',
        releaseNotes: 'BikriBolt 2.2.0-rc1 Release Candidate: Awaiting SAMGROVE QA sign-off.',
        approvalStatus: 'pending',
        approvedByUid: null,
        approvedAt: null,
      },
    ];
    const existingReleaseVersions = new Set(
      (
        await db
          .select({ version: softwareReleases.version })
          .from(softwareReleases)
          .where(eq(softwareReleases.productId, bikribolt.id))
      ).map((r) => r.version)
    );
    const missingReleases = releaseSeeds.filter((rel) => !existingReleaseVersions.has(rel.version));
    if (missingReleases.length > 0) {
      await db.insert(softwareReleases).values(missingReleases).onConflictDoNothing();
    }
  }

  // 6. Seed/backfill representative Company License for BikriBolt so Central Licensing Console & Verifier work out of the box
  if (bikribolt) {
    const lifetimePlan = (
      await db
        .select()
        .from(licensePlans)
        .where(eq(licensePlans.slug, 'bikribolt-lifetime'))
        .limit(1)
    )[0];

    if (lifetimePlan) {
      const sampleKey = 'SGLIC-BIKRIBOLT-2026-PADMA01';
      const existingLicense = await db
        .select()
        .from(companyLicenses)
        .where(eq(companyLicenses.licenseKey, sampleKey))
        .limit(1);

      const now = new Date();
      const oneYearLater = new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000);
      let licRow = existingLicense[0];

      if (!licRow) {
        const insertedLicense = await db
          .insert(companyLicenses)
          .values({
            licenseKey: sampleKey,
            licenseKeyHash: hashLicenseKey(sampleKey),
            licenseKeyMasked: maskLicenseKey(sampleKey),
            companyId: padmaCompany?.id ?? null,
            companyName: 'Padma Retail Group Ltd.',
            companyEmail: 'licensing@padmaretail.example',
            linkedTenantId: externalTenantId,
            productId: bikribolt.id,
            planId: lifetimePlan.id,
            licenseType: 'lifetime',
            status: 'active',
            installationTypeSupport: 'hybrid',
            cloudInstallLimit: 1,
            selfHostedInstallLimit: 2,
            cloudDomainLimit: 1,
            selfHostedDomainLimit: 2,
            branchLimit: 10,
            offlineGraceDays: 30,
            expiresAt: null, // Lifetime software usage only
            updatesUntil: oneYearLater, // Separate entitlement
            supportUntil: oneYearLater, // Separate entitlement
            entitledModules: bikribolt.modules,
            entitledAddons: ['multi_warehouse_sync', 'bangla_invoice_pack'],
            notes: 'Seeded hybrid lifetime license: software usage perpetual; updates & support valid 12 months.',
          })
          .returning();

        licRow = insertedLicense[0];

        const installUuid = crypto.randomUUID();
        const insertedInstall = await db
          .insert(licenseInstallations)
          .values({
            licenseId: licRow.id,
            installationUuid: installUuid,
            installationType: 'self_hosted',
            domain: 'erp.padmaretail.example',
            domainVerified: true,
            branchCode: 'DHK-HQ',
            branchName: 'Dhaka Gulshan Flagship',
            appVersion: '2.0.0',
            environmentLabel: 'production',
            status: 'active',
          })
          .returning();

        await db.insert(licenseValidationLogs).values({
          licenseId: licRow.id,
          installationUuid: installUuid,
          eventType: 'activate',
          outcome: 'allowed',
          details: { branch: 'DHK-HQ', installationType: 'self_hosted' },
        });

        await db.insert(licenseTransferRequests).values({
          licenseId: licRow.id,
          installationId: insertedInstall[0].id,
          requestType: 'domain_change',
          requestedByEmail: 'admin@padmaretail.example',
          currentValue: 'erp.padmaretail.example',
          requestedValue: 'commerce.padmaretail.example',
          reason: 'Consolidating primary self-hosted storefront domain for Q1 launch.',
          status: 'pending',
        });
      } else if (!licRow.licenseKeyHash || !licRow.companyId) {
        const [updatedLic] = await db
          .update(companyLicenses)
          .set({
            licenseKeyHash: licRow.licenseKeyHash ?? hashLicenseKey(sampleKey),
            licenseKeyMasked: licRow.licenseKeyMasked ?? maskLicenseKey(sampleKey),
            companyId: licRow.companyId ?? padmaCompany?.id ?? null,
          })
          .where(eq(companyLicenses.id, licRow.id))
          .returning();
        licRow = updatedLic;
      }

      if (licRow) {
        // Ensure HQ branch, domain record, entitlements, and initial history exist idempotently (SELECT-first)
        const existingBranches = await db
          .select({ branchCode: companyBranches.branchCode })
          .from(companyBranches)
          .where(and(eq(companyBranches.licenseId, licRow.id), eq(companyBranches.branchCode, 'DHK-HQ')))
          .limit(1);

        if (existingBranches.length === 0) {
          await db
            .insert(companyBranches)
            .values({
              licenseId: licRow.id,
              companyId: padmaCompany?.id ?? licRow.companyId,
              branchCode: 'DHK-HQ',
              branchName: 'Dhaka Gulshan Flagship',
              city: 'Dhaka',
              countryCode: 'BD',
              status: 'active',
            })
            .onConflictDoNothing();
        }

        const existingLicDomains = await db
          .select({ id: licenseDomains.id })
          .from(licenseDomains)
          .where(
            and(
              eq(licenseDomains.licenseId, licRow.id),
              eq(licenseDomains.domain, 'erp.padmaretail.example')
            )
          )
          .limit(1);

        if (existingLicDomains.length === 0) {
          const [firstInstall] = await db
            .select()
            .from(licenseInstallations)
            .where(eq(licenseInstallations.licenseId, licRow.id))
            .limit(1);

          await db
            .insert(licenseDomains)
            .values({
              licenseId: licRow.id,
              installationId: firstInstall?.id ?? null,
              domain: 'erp.padmaretail.example',
              deploymentType: 'self_hosted',
              txtRecordName: '_samgrove-verify.erp.padmaretail.example',
              verificationToken: 'samgrove-lic-verify=padma-dhk-01',
              verificationStatus: 'verified',
              approvalStatus: 'approved',
              verifiedAt: now,
              approvedByUid: 'samgrove-seed',
              approvedAt: now,
            })
            .onConflictDoNothing();
        }

        // Seed base product entitlement + modules + add-ons with independent update periods
        const entRows = [
          {
            licenseId: licRow.id,
            itemKey: bikribolt.slug,
            itemName: bikribolt.name,
            itemKind: 'product',
            isCore: true,
            status: 'active',
            expiresAt: null,
            updatesUntil: licRow.updatesUntil ?? oneYearLater,
            supportUntil: licRow.supportUntil ?? oneYearLater,
          },
          ...licRow.entitledModules.map((modKey) => ({
            licenseId: licRow.id,
            itemKey: modKey,
            itemName: modKey.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase()),
            itemKind: 'module',
            isCore: false,
            status: 'active',
            expiresAt: null,
            updatesUntil: licRow.updatesUntil ?? oneYearLater,
            supportUntil: licRow.supportUntil ?? oneYearLater,
          })),
          ...licRow.entitledAddons.map((addonKey) => ({
            licenseId: licRow.id,
            itemKey: addonKey,
            itemName: addonKey.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase()),
            itemKind: 'addon',
            isCore: false,
            status: 'active',
            expiresAt: null,
            updatesUntil: licRow.updatesUntil ?? oneYearLater,
            supportUntil: licRow.supportUntil ?? oneYearLater,
          })),
        ];

        const existingEntKeys = new Set(
          (
            await db
              .select({ itemKind: licenseEntitlements.itemKind, itemKey: licenseEntitlements.itemKey })
              .from(licenseEntitlements)
              .where(eq(licenseEntitlements.licenseId, licRow.id))
          ).map((e) => `${e.itemKind}:${e.itemKey}`)
        );
        const missingEnts = entRows.filter(
          (ent) => !existingEntKeys.has(`${ent.itemKind}:${ent.itemKey}`)
        );
        if (missingEnts.length > 0) {
          await db.insert(licenseEntitlements).values(missingEnts).onConflictDoNothing();
        }

        const existingHistory = await db
          .select({ id: licenseHistoryEvents.id })
          .from(licenseHistoryEvents)
          .where(eq(licenseHistoryEvents.licenseId, licRow.id))
          .limit(1);

        if (existingHistory.length === 0) {
          await db.insert(licenseHistoryEvents).values([
            {
              licenseId: licRow.id,
              eventType: 'created',
              actorUid: 'samgrove-authority',
              actorEmail: 'operations@samgrove.com',
              previousState: {},
              newState: {
                status: 'active',
                licenseType: 'lifetime',
                product: 'bikribolt',
                branchLimit: licRow.branchLimit,
              },
              reason: 'Initial Central Licensing Authority issuance.',
            },
            {
              licenseId: licRow.id,
              eventType: 'activated',
              actorUid: 'samgrove-authority',
              actorEmail: 'licensing@padmaretail.example',
              previousState: {},
              newState: {
                domain: 'erp.padmaretail.example',
                branchCode: 'DHK-HQ',
                installationType: 'self_hosted',
              },
              reason: 'Primary headquarters self-hosted node activated.',
            },
          ]);
        }
      }
    }
  }
    },
    dbOptions
  );
}

