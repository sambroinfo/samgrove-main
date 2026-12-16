import React, { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ArrowLeft, Check, Shield } from 'lucide-react';
import { BrandSlot } from '../components/BrandSlot';
import { useLocale } from '../context/LocaleContext';
import { PUBLIC_CATALOG_PRODUCTS } from '../domain/productCatalog.ts';

interface LicensePlan {
  id: number;
  slug: string;
  name: string;
  licenseType: string;
  cloudInstallLimit: number;
  selfHostedInstallLimit: number;
  cloudDomainLimit: number;
  selfHostedDomainLimit: number;
  branchLimit: number;
  offlineGraceDays: number;
  updateEntitlementMonths: number;
  supportEntitlementMonths: number;
  priceBdt: number;
  priceUsd: number;
}

interface ProductDetail {
  id: number;
  slug: string;
  name: string;
  tagline: string;
  taglineBn: string;
  category: string;
  description: string;
  descriptionBn: string;
  logoSlotUrl?: string | null;
  screenshotSlotUrl?: string | null;
  supportedDeploymentTypes: string[];
  features: string[];
  modules: string[];
}

export const ProductDetailPage: React.FC = () => {
  const { slug } = useParams<{ slug: string }>();
  const { locale, formatPrice } = useLocale();
  const [product, setProduct] = useState<ProductDetail | null>(null);
  const [plans, setPlans] = useState<LicensePlan[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!slug) return;
    setLoading(true);
    fetch(`/api/public/products/${encodeURIComponent(slug)}`)
      .then(async (res) => {
        if (!res.ok) throw new Error('Product not found.');
        return res.json();
      })
      .then((data) => {
        setProduct(data.product);
        setPlans(data.plans ?? []);
        setError(null);
      })
      .catch((err) => {
        const fallback = PUBLIC_CATALOG_PRODUCTS.find((item) => item.slug === slug);
        if (fallback) {
          setProduct(fallback);
          setPlans([]);
          setError(null);
        } else {
          setError(err instanceof Error ? err.message : 'Unable to load product.');
        }
      })
      .finally(() => setLoading(false));
  }, [slug]);

  if (loading) {
    return (
      <div className="mx-auto max-w-6xl px-6 py-14">
        <div className="h-96 animate-pulse rounded-xl bg-[#131824]" />
      </div>
    );
  }

  if (error || !product) {
    return (
      <div className="mx-auto max-w-4xl px-6 py-16 text-center">
        <h1 className="font-display text-2xl font-bold text-white">Product Not Found</h1>
        <p className="mt-2 text-sm text-slate-400">{error}</p>
        <Link
          to="/products"
          className="mt-6 inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-sm font-semibold text-white"
        >
          <ArrowLeft className="h-4 w-4" />
          Back to Catalog
        </Link>
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-7xl px-6 py-12">
      <Link
        to="/products"
        className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-white"
      >
        <ArrowLeft className="h-3.5 w-3.5" />
        Back to Software Catalog
      </Link>

      <div className="mt-6 grid gap-10 lg:grid-cols-12">
        <div className="lg:col-span-6">
          <div className="flex items-center justify-between gap-4">
            <p className="text-xs font-medium text-blue-400">{product.category}</p>
            <BrandSlot name={product.name} assetUrl={product.logoSlotUrl} kind="logo" />
          </div>
          <h1 className="mt-3 font-display text-4xl font-bold tracking-tight text-white">
            {product.name}
          </h1>
          <p className="mt-1 text-lg font-medium text-slate-300">
            {locale === 'bn' ? product.taglineBn : product.tagline}
          </p>
          <p className="mt-5 text-sm leading-relaxed text-slate-300">
            {locale === 'bn' ? product.descriptionBn : product.description}
          </p>

          <div className="mt-6 rounded-xl border border-white/[0.08] bg-[#131824] p-5">
            <h2 className="text-sm font-semibold text-white">Core Platform Capabilities</h2>
            <ul className="mt-3 space-y-2.5 text-sm text-slate-300">
              {product.features.map((feat) => (
                <li key={feat} className="flex items-start gap-2.5">
                  <Check className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                  <span>{feat}</span>
                </li>
              ))}
            </ul>
          </div>

          <div className="mt-4 text-xs text-slate-400">
            Entitled Core Modules: <span className="font-mono text-slate-200">{product.modules.join(' · ')}</span>
          </div>
        </div>

        <div className="lg:col-span-6">
          <BrandSlot
            name={product.name}
            assetUrl={product.screenshotSlotUrl}
            kind="screenshot"
            subtitle={`Official ${product.name} screenshot preview slot (configurable by SAMGROVE Primary Tenant).`}
          />

          <div className="mt-6 rounded-xl border border-white/[0.08] bg-[#131824] p-5">
            <div className="flex items-center gap-2 text-sm font-semibold text-white">
              <Shield className="h-4 w-4 text-violet-400" />
              <span>Central Licensing Policy</span>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-300">
              {product.name} separates software usage rights from update and support entitlements. Lifetime licenses grant perpetual software usage only; updates and support remain independent renewable entitlements. All installations receive signed Ed25519 JWS tokens with up to 30 days offline grace.
            </p>
          </div>
        </div>
      </div>

      {/* Licensing Tiers */}
      <section className="mt-12 border-t border-white/[0.08] pt-10">
        <h2 className="font-display text-2xl font-semibold text-white">
          License Plans & Installation Entitlements
        </h2>
        {plans.length > 0 ? (
          <div className="mt-6 grid gap-6 md:grid-cols-3">
            {plans.map((plan) => (
            <div
              key={plan.id}
              className="flex flex-col justify-between rounded-xl border border-white/[0.08] bg-[#131824] p-6"
            >
              <div>
                <p className="text-xs font-medium text-blue-400">
                  {plan.licenseType.toUpperCase()}
                </p>
                <h3 className="mt-1 font-display text-xl font-bold text-white">{plan.name}</h3>
                <p className="mt-3 font-mono text-2xl font-bold text-white tabular-nums">
                  {product.slug === 'campus-suite' ? 'Custom Pricing - Contact for Price' : plan.priceUsd === 0 ? 'Free Trial' : formatPrice(plan.priceBdt, plan.priceUsd)}
                </p>
                <dl className="mt-5 space-y-2 border-t border-white/[0.06] pt-4 text-xs text-slate-300">
                  <div className="flex justify-between">
                    <dt className="text-slate-400">Cloud Install / Domain Limit</dt>
                    <dd className="font-mono tabular-nums">
                      {plan.cloudInstallLimit} / {plan.cloudDomainLimit}
                    </dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-slate-400">Self-Hosted Install / Domain</dt>
                    <dd className="font-mono tabular-nums">
                      {plan.selfHostedInstallLimit} / {plan.selfHostedDomainLimit}
                    </dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-slate-400">Authorized Branches</dt>
                    <dd className="font-mono tabular-nums">{plan.branchLimit}</dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-slate-400">Offline JWS Grace</dt>
                    <dd className="font-mono tabular-nums">{plan.offlineGraceDays} days</dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-slate-400">Updates / Support Term</dt>
                    <dd className="font-mono tabular-nums">
                      {plan.updateEntitlementMonths}m / {plan.supportEntitlementMonths}m
                    </dd>
                  </div>
                </dl>
              </div>
              <Link
                to="/licensing"
                className="mt-6 block rounded-lg border border-white/15 py-2.5 text-center text-xs font-semibold text-white hover:bg-white/5"
              >
                Verify Entitlement Policy
              </Link>
            </div>
            ))}
          </div>
        ) : (
          <div className="mt-6 rounded-xl border border-white/[0.08] bg-[#131824] p-5 text-sm text-slate-300">
            Pricing, plan availability, and installation limits are confirmed by SR Tech &amp; Communication during the provisioning review.
          </div>
        )}
      </section>
    </div>
  );
};
