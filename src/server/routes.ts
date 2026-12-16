import dns from 'node:dns/promises';
import { Router, type Request, type Response } from 'express';
import { and, desc, eq } from 'drizzle-orm';
import { z } from 'zod';
import { withTenantDb } from '../db/index.ts';
import {
  auditLogs,
  licensePlans,
  platformIdentities,
  platformModules,
  samgroveInquiries,
  softwareProducts,
  tenantDomains,
  tenantModules,
  tenants,
} from '../db/schema.ts';
import {
  createRequireAuth,
  requirePlatformOwner,
  requireTenantScope,
  type AuthRequest,
  type VerifyIdTokenFn,
} from './authMiddleware.ts';
import { checkModuleEntitlementForTenant } from './entitlementGuard.ts';
import { registerLicensingRoutes, type ResolveTxtFn } from './licensingRoutes.ts';
import { ensurePlatformSeeded } from './seedData.ts';

export interface ApiRouterDeps {
  verifyIdToken?: VerifyIdTokenFn;
  resolveTxt?: ResolveTxtFn;
  publicRateLimitMax?: number;
  adminRateLimitMax?: number;
}

export function createApiRouter(deps: ApiRouterDeps = {}) {
  const apiRouter = Router();
  const requireAuthMiddleware = createRequireAuth(deps.verifyIdToken);
  const resolveTxtFn: ResolveTxtFn = deps.resolveTxt ?? ((host) => dns.resolveTxt(host));

  // Liveness must not depend on PostgreSQL or platform seeding.
  apiRouter.get('/health', (_req: Request, res: Response) => {
    res.json({ status: 'ok', brand: 'SAMGROVE', parent: 'SR Tech & Communication' });
  });

  // Ensure initial catalog & platform identity exist on first data request (lazy, no boot probe)
  apiRouter.use(async (_req, res, next) => {
    try {
      await ensurePlatformSeeded();
      next();
    } catch (error) {
      console.error('Database initialization error:', error);
      res.status(503).json({
        error: 'Platform database is temporarily unavailable. Verify database connectivity and administrative bootstrap readiness.',
      });
    }
  });

  // ============================================================================
  // PUBLIC ROUTES (Corporate Website, Catalog, Inquiries)
  // ============================================================================

  apiRouter.get('/public/catalog', async (_req: Request, res: Response) => {
    try {
      const payload = await withTenantDb({ mode: 'public_catalog' }, async (tx) => {
        const [identity] = await tx.select().from(platformIdentities).limit(1);
        const products = await tx
          .select()
          .from(softwareProducts)
          .orderBy(softwareProducts.sortOrder);
        const plans = await tx.select().from(licensePlans);
        const modules = await tx
          .select()
          .from(platformModules)
          .orderBy(platformModules.sortOrder);

        return {
          identity: identity ?? {
            brandName: 'SAMGROVE',
            parentCompany: 'SR Tech & Communication',
            attributionText: 'SAMGROVE — A Technology Brand of SR Tech & Communication.',
            primaryMarket: 'BD',
            defaultCurrency: 'BDT',
          },
          products: products.map((p) => ({
            ...p,
            plans: plans.filter((pl) => pl.productId === p.id),
          })),
          modulesCount: modules.length,
          modules,
        };
      });

      res.json(payload);
    } catch (error) {
      console.error('Failed to load catalog:', error);
      res.status(500).json({ error: 'Unable to load product catalog.' });
    }
  });

  apiRouter.get('/public/products/:slug', async (req: Request, res: Response) => {
    const slug = String(req.params.slug ?? '').trim();
    if (!slug) {
      res.status(400).json({ error: 'Product slug is required.' });
      return;
    }
    try {
      const result = await withTenantDb({ mode: 'public_catalog' }, async (tx) => {
        const [product] = await tx
          .select()
          .from(softwareProducts)
          .where(eq(softwareProducts.slug, slug))
          .limit(1);
        if (!product) {
          return null;
        }
        const plans = await tx
          .select()
          .from(licensePlans)
          .where(eq(licensePlans.productId, product.id));
        return { product, plans };
      });
      if (!result) {
        res.status(404).json({ error: 'Software product not found.' });
        return;
      }
      res.json(result);
    } catch (error) {
      console.error('Failed to load product detail:', error);
      res.status(500).json({ error: 'Unable to load product details.' });
    }
  });

  const inquirySchema = z.object({
    fullName: z.string().trim().min(2).max(120),
    companyName: z.string().trim().min(2).max(160),
    email: z.string().trim().email().max(180),
    countryCode: z.string().trim().min(2).max(4).default('BD'),
    productSlug: z.string().trim().min(2).max(80),
    deploymentPreference: z.enum(['cloud', 'self_hosted', 'hybrid']).default('cloud'),
    message: z.string().trim().min(10).max(2000),
  });

  apiRouter.post('/public/inquiries', async (req: Request, res: Response) => {
    const parsed = inquirySchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid inquiry fields.', issues: parsed.error.issues });
      return;
    }
    try {
      const result = await withTenantDb({ mode: 'public_inquiry' }, async (tx) => {
        const [primaryTenant] = await tx
          .select()
          .from(tenants)
          .where(eq(tenants.slug, 'samgrove-primary'))
          .limit(1);
        if (!primaryTenant) {
          return null;
        }
        await tx.insert(samgroveInquiries).values({
          tenantId: primaryTenant.id,
          ...parsed.data,
          status: 'new',
        });
        return {
          status: 'new' as const,
          createdAt: new Date().toISOString(),
        };
      });
      if (!result) {
        res.status(500).json({ error: 'Primary SAMGROVE tenant is not initialized.' });
        return;
      }

      res.status(201).json({
        status: result.status,
        createdAt: result.createdAt,
        message: 'Your inquiry has been logged to SAMGROVE Operations.',
      });
    } catch (error) {
      console.error('Failed to store inquiry:', error);
      res.status(500).json({ error: 'Unable to record inquiry right now.' });
    }
  });

  // ============================================================================
  // CENTRAL LICENSING AUTHORITY ROUTES (/api/licensing/*)
  // ============================================================================

  registerLicensingRoutes(apiRouter, {
    requireAuthMiddleware,
    resolveTxt: resolveTxtFn,
    publicRateLimitMax: deps.publicRateLimitMax,
    adminRateLimitMax: deps.adminRateLimitMax,
  });

  // ============================================================================
  // AUTHENTICATED ACTOR SESSION INFO
  // ============================================================================

  apiRouter.get('/auth/me', requireAuthMiddleware, async (req: AuthRequest, res: Response) => {
    res.json({
      actor: req.actor,
    });
  });

  // ============================================================================
  // PLATFORM OWNER GLOBAL CONSOLE (/api/platform/*)
  // ============================================================================

  apiRouter.get(
    '/platform/overview',
    requireAuthMiddleware,
    requirePlatformOwner,
    async (req: AuthRequest, res: Response) => {
      try {
        const overview = await withTenantDb(
          {
            mode: 'platform_owner',
            userUid: req.actor!.uid,
            isPlatformOwner: true,
          },
          async (tx) => {
            const allTenants = await tx.select().from(tenants).orderBy(desc(tenants.createdAt));
            const allModules = await tx
              .select()
              .from(platformModules)
              .orderBy(platformModules.sortOrder);
            const allDomains = await tx.select().from(tenantDomains);
            const recentAudits = await tx
              .select()
              .from(auditLogs)
              .orderBy(desc(auditLogs.createdAt))
              .limit(25);

            return {
              tenants: allTenants,
              modules: allModules,
              domains: allDomains,
              auditLogs: recentAudits,
            };
          }
        );

        res.json(overview);
      } catch (error) {
        console.error('Platform overview error:', error);
        res.status(500).json({ error: 'Failed to load platform overview.' });
      }
    }
  );

  const createTenantSchema = z.object({
    name: z.string().trim().min(2).max(160),
    slug: z
      .string()
      .trim()
      .min(2)
      .max(60)
      .regex(/^[a-z0-9-]+$/),
    countryCode: z.string().trim().min(2).max(4).default('BD'),
    currency: z.enum(['BDT', 'USD']).default('BDT'),
    defaultLocale: z.enum(['en', 'bn']).default('en'),
    contactEmail: z.string().trim().email(),
    storefrontExperience: z
      .enum(['corporate', 'saas_store', 'commerce', 'digital_market', 'marketplace', 'product_site'])
      .default('commerce'),
  });

  apiRouter.post(
    '/platform/tenants',
    requireAuthMiddleware,
    requirePlatformOwner,
    async (req: AuthRequest, res: Response) => {
      const parsed = createTenantSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid tenant payload.', issues: parsed.error.issues });
        return;
      }

      try {
        const created = await withTenantDb(
          {
            mode: 'platform_owner',
            userUid: req.actor!.uid,
            isPlatformOwner: true,
          },
          async (tx) => {
            const [tenantRow] = await tx
              .insert(tenants)
              .values({
                name: parsed.data.name,
                slug: parsed.data.slug,
                tenantType: 'external',
                status: 'active',
                countryCode: parsed.data.countryCode,
                currency: parsed.data.currency,
                defaultLocale: parsed.data.defaultLocale,
                isolationMode: 'shared_rls',
                contactEmail: parsed.data.contactEmail,
                themeConfig: {
                  mode: 'dark',
                  accentPrimary: '#3B82F6',
                  accentSecondary: '#10B981',
                  storefrontExperience: parsed.data.storefrontExperience,
                  headerNavigation: [
                    { label: 'Home', href: '/' },
                    { label: 'Catalog', href: '/catalog' },
                  ],
                },
              })
              .returning();

            const coreModules = await tx.select().from(platformModules);
            for (const m of coreModules) {
              await tx.insert(tenantModules).values({
                tenantId: tenantRow.id,
                moduleKey: m.key,
                enabled: m.defaultEnabled,
                config: {},
              });
            }

            await tx.insert(auditLogs).values({
              actorUid: req.actor?.uid,
              actorEmail: req.actor?.email,
              tenantId: tenantRow.id,
              action: 'tenant.provisioned',
              resourceType: 'tenant',
              resourceId: tenantRow.id,
              metadata: { slug: tenantRow.slug, countryCode: tenantRow.countryCode },
            });

            return tenantRow;
          }
        );

        res.status(201).json(created);
      } catch (error) {
        console.error('Create tenant failed:', error);
        res.status(400).json({ error: 'Could not provision tenant (slug may already exist).' });
      }
    }
  );

  apiRouter.patch(
    '/platform/tenants/:id/status',
    requireAuthMiddleware,
    requirePlatformOwner,
    async (req: AuthRequest, res: Response) => {
      const tenantId = String(req.params.id);
      const parsed = z.object({ status: z.enum(['active', 'pending', 'suspended']) }).safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid tenant status.' });
        return;
      }
      try {
        const outcome = await withTenantDb(
          {
            mode: 'platform_owner',
            userUid: req.actor!.uid,
            isPlatformOwner: true,
          },
          async (tx) => {
            const [existing] = await tx.select().from(tenants).where(eq(tenants.id, tenantId)).limit(1);
            if (!existing) {
              return { status: 404 as const, body: { error: 'Tenant not found.' } };
            }
            if (existing.tenantType === 'primary' && parsed.data.status === 'suspended') {
              return {
                status: 400 as const,
                body: { error: 'Cannot suspend the primary SAMGROVE tenant.' },
              };
            }

            const [updated] = await tx
              .update(tenants)
              .set({ status: parsed.data.status, updatedAt: new Date() })
              .where(eq(tenants.id, tenantId))
              .returning();

            await tx.insert(auditLogs).values({
              actorUid: req.actor?.uid,
              actorEmail: req.actor?.email,
              tenantId: updated.id,
              action: `tenant.status.${parsed.data.status}`,
              resourceType: 'tenant',
              resourceId: updated.id,
              metadata: { previousStatus: existing.status, newStatus: parsed.data.status },
            });

            return { status: 200 as const, body: updated };
          }
        );

        res.status(outcome.status).json(outcome.body);
      } catch (error) {
        console.error('Update tenant status error:', error);
        res.status(500).json({ error: 'Failed to update tenant status.' });
      }
    }
  );

  apiRouter.post(
    '/platform/domains/:id/verify-check',
    requireAuthMiddleware,
    requirePlatformOwner,
    async (req: AuthRequest, res: Response) => {
      const domainId = Number(req.params.id);
      if (!Number.isInteger(domainId)) {
        res.status(400).json({ error: 'Invalid domain ID.' });
        return;
      }

      try {
        const domain = await withTenantDb(
          {
            mode: 'platform_owner',
            userUid: req.actor!.uid,
            isPlatformOwner: true,
          },
          async (tx) => {
            const [row] = await tx
              .select()
              .from(tenantDomains)
              .where(eq(tenantDomains.id, domainId))
              .limit(1);
            return row ?? null;
          }
        );

        if (!domain) {
          res.status(404).json({ error: 'Domain record not found.' });
          return;
        }

        let verified = false;
        let lookupNote = '';
        try {
          const records = await resolveTxtFn(domain.hostname);
          const flat = records.flat();
          verified = flat.some((entry) => entry.includes(domain.verificationToken));
          lookupNote = verified
            ? 'DNS TXT verification token matched.'
            : 'DNS TXT record queried, but verification token was not found.';
        } catch (dnsErr) {
          verified = false;
          lookupNote =
            dnsErr instanceof Error
              ? `DNS TXT lookup unavailable (${dnsErr.message}). Add TXT record before activating.`
              : 'DNS TXT lookup failed.';
        }

        const updated = await withTenantDb(
          {
            mode: 'platform_owner',
            userUid: req.actor!.uid,
            isPlatformOwner: true,
          },
          async (tx) => {
            const [row] = await tx
              .update(tenantDomains)
              .set({
                verificationStatus: verified ? 'verified' : 'failed',
                sslStatus: verified ? 'pending_infra' : 'not_provisioned',
              })
              .where(eq(tenantDomains.id, domain.id))
              .returning();

            await tx.insert(auditLogs).values({
              actorUid: req.actor?.uid,
              actorEmail: req.actor?.email,
              tenantId: domain.tenantId,
              action: 'domain.dns_verification_checked',
              resourceType: 'tenant_domain',
              resourceId: String(domain.id),
              metadata: { hostname: domain.hostname, verified, lookupNote },
            });

            return row;
          }
        );

        res.json({ domain: updated, lookupNote });
      } catch (error) {
        console.error('Domain verification error:', error);
        res.status(500).json({ error: 'Unable to run DNS verification check.' });
      }
    }
  );

  // ============================================================================
  // TENANT OPERATIONS DASHBOARD (/api/tenant/*) - Strict Tenant Isolation + Entitlement Enforcement
  // ============================================================================

  apiRouter.get(
    '/tenant/overview',
    requireAuthMiddleware,
    requireTenantScope('tenant:read'),
    async (req: AuthRequest, res: Response) => {
      const tenantId = req.tenantContext!.tenantId;
      try {
        const overview = await withTenantDb(
          {
            mode: 'tenant_scoped',
            tenantId,
            userUid: req.actor!.uid,
            isPlatformOwner: req.actor!.isPlatformOwner,
          },
          async (tx) => {
            const [tenant] = await tx.select().from(tenants).where(eq(tenants.id, tenantId)).limit(1);
            const modules = await tx
              .select({
                id: tenantModules.id,
                moduleKey: tenantModules.moduleKey,
                enabled: tenantModules.enabled,
                name: platformModules.name,
                category: platformModules.category,
                isCore: platformModules.isCore,
              })
              .from(tenantModules)
              .innerJoin(platformModules, eq(tenantModules.moduleKey, platformModules.key))
              .where(eq(tenantModules.tenantId, tenantId))
              .orderBy(platformModules.sortOrder);

            const domains = await tx
              .select()
              .from(tenantDomains)
              .where(eq(tenantDomains.tenantId, tenantId));

            const inquiries = await tx
              .select()
              .from(samgroveInquiries)
              .where(eq(samgroveInquiries.tenantId, tenantId))
              .orderBy(desc(samgroveInquiries.createdAt));

            const products =
              tenant?.tenantType === 'primary'
                ? await tx.select().from(softwareProducts).orderBy(softwareProducts.sortOrder)
                : [];

            return {
              tenant,
              role: req.tenantContext!.role,
              modules,
              domains,
              inquiries,
              products,
            };
          }
        );

        res.json(overview);
      } catch (error) {
        console.error('Tenant overview failed:', error);
        res.status(500).json({ error: 'Unable to load tenant workspace.' });
      }
    }
  );

  apiRouter.patch(
    '/tenant/modules/:moduleKey',
    requireAuthMiddleware,
    requireTenantScope('modules:manage'),
    async (req: AuthRequest, res: Response) => {
      const tenantId = req.tenantContext!.tenantId;
      const moduleKey = String(req.params.moduleKey);
      const parsed = z.object({ enabled: z.boolean() }).safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid module toggle payload.' });
        return;
      }

      try {
        const outcome = await withTenantDb(
          {
            mode: 'tenant_scoped',
            tenantId,
            userUid: req.actor!.uid,
            isPlatformOwner: req.actor!.isPlatformOwner,
          },
          async (tx) => {
            const [tenant] = await tx.select().from(tenants).where(eq(tenants.id, tenantId)).limit(1);
            const [modDef] = await tx
              .select()
              .from(platformModules)
              .where(eq(platformModules.key, moduleKey))
              .limit(1);
            if (!modDef) {
              return { status: 404 as const, body: { error: 'Module not found.' } };
            }
            if (modDef.isCore && !parsed.data.enabled) {
              return {
                status: 400 as const,
                body: { error: 'Core platform modules cannot be disabled.' },
              };
            }

            // Enforce server-side module entitlement for external tenants:
            // tenant administrators cannot enable unpurchased modules or add-ons.
            if (parsed.data.enabled && !modDef.isCore && tenant?.tenantType !== 'primary') {
              const check = await checkModuleEntitlementForTenant(tenantId, moduleKey);
              if (!check.allowed) {
                await tx.insert(auditLogs).values({
                  actorUid: req.actor?.uid,
                  actorEmail: req.actor?.email,
                  tenantId,
                  action: 'tenant.module.denied_unpurchased',
                  resourceType: 'tenant_module',
                  resourceId: moduleKey,
                  metadata: { reason: check.reason },
                });
                return {
                  status: 403 as const,
                  body: {
                    error: check.reason,
                    code: 'MODULE_NOT_ENTITLED',
                    moduleKey,
                  },
                };
              }
            }

            const [updated] = await tx
              .update(tenantModules)
              .set({ enabled: parsed.data.enabled, updatedAt: new Date() })
              .where(and(eq(tenantModules.tenantId, tenantId), eq(tenantModules.moduleKey, moduleKey)))
              .returning();

            await tx.insert(auditLogs).values({
              actorUid: req.actor?.uid,
              actorEmail: req.actor?.email,
              tenantId,
              action: 'tenant.module.toggled',
              resourceType: 'tenant_module',
              resourceId: moduleKey,
              metadata: { enabled: parsed.data.enabled },
            });

            return { status: 200 as const, body: updated };
          }
        );

        res.status(outcome.status).json(outcome.body);
      } catch (error) {
        console.error('Module toggle error:', error);
        res.status(500).json({ error: 'Failed to update module state.' });
      }
    }
  );

  apiRouter.patch(
    '/tenant/products/:id/assets',
    requireAuthMiddleware,
    requireTenantScope('tenant:write'),
    async (req: AuthRequest, res: Response) => {
      const productId = Number(req.params.id);
      if (!Number.isInteger(productId)) {
        res.status(400).json({ error: 'Invalid product ID.' });
        return;
      }

      const parsed = z
        .object({
          logoSlotUrl: z.string().trim().url().or(z.literal('')).nullable().optional(),
          screenshotSlotUrl: z.string().trim().url().or(z.literal('')).nullable().optional(),
        })
        .safeParse(req.body);

      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid asset URL format.' });
        return;
      }

      try {
        const outcome = await withTenantDb(
          {
            mode: 'tenant_scoped',
            tenantId: req.tenantContext!.tenantId,
            userUid: req.actor!.uid,
            isPlatformOwner: req.actor!.isPlatformOwner,
          },
          async (tx) => {
            const [tenant] = await tx
              .select()
              .from(tenants)
              .where(eq(tenants.id, req.tenantContext!.tenantId))
              .limit(1);
            if (tenant?.tenantType !== 'primary' && !req.actor?.isPlatformOwner) {
              return {
                status: 403 as const,
                body: { error: 'Only SAMGROVE Primary Tenant can update official product assets.' },
              };
            }

            const [updated] = await tx
              .update(softwareProducts)
              .set({
                logoSlotUrl: parsed.data.logoSlotUrl || null,
                screenshotSlotUrl: parsed.data.screenshotSlotUrl || null,
                updatedAt: new Date(),
              })
              .where(eq(softwareProducts.id, productId))
              .returning();

            return { status: 200 as const, body: updated };
          }
        );

        res.status(outcome.status).json(outcome.body);
      } catch (error) {
        console.error('Product asset update failed:', error);
        res.status(500).json({ error: 'Failed to update product brand asset slots.' });
      }
    }
  );

  return apiRouter;
}

export const apiRouter = createApiRouter();

