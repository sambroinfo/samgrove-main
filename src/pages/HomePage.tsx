import React, { Suspense, lazy, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, CheckCircle2, Globe2, Layers, ShieldCheck } from 'lucide-react';
import type { FocusNodeId } from '../components/three/EcosystemHeroCanvas';
import { BrandSlot } from '../components/BrandSlot';
import { useLocale } from '../context/LocaleContext';
import { PUBLIC_CATALOG_PRODUCTS } from '../domain/productCatalog.ts';

const EcosystemHeroCanvas = lazy(() =>
  import('../components/three/EcosystemHeroCanvas').then((module) => ({
    default: module.EcosystemHeroCanvas,
  }))
);

interface CatalogProduct {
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
  basePricingBdt: number;
  basePricingUsd: number;
  supportedDeploymentTypes: string[];
  modules: string[];
  isFallback?: boolean;
}

export const HomePage: React.FC = () => {
  const { copy, locale, currency, setLocale, setCurrency, formatPrice } = useLocale();
  const [products, setProducts] = useState<CatalogProduct[]>(PUBLIC_CATALOG_PRODUCTS);
  const [modulesCount, setModulesCount] = useState<number>(30);
  const [loading, setLoading] = useState(false);
  const [focusedNode, setFocusedNode] = useState<FocusNodeId>('overview');

  // Inquiry form state
  const [fullName, setFullName] = useState('');
  const [companyName, setCompanyName] = useState('');
  const [email, setEmail] = useState('');
  const [countryCode, setCountryCode] = useState('BD');
  const [productSlug, setProductSlug] = useState('bikribolt');
  const [deploymentPreference, setDeploymentPreference] = useState<'cloud' | 'self_hosted' | 'hybrid'>('cloud');
  const [message, setMessage] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [submitResult, setSubmitResult] = useState<{ ok: boolean; text: string } | null>(null);

  useEffect(() => {
    let mounted = true;
    fetch('/api/public/catalog')
      .then(async (res) => {
        if (!res.ok) throw new Error('Live catalog is unavailable.');
        return res.json();
      })
      .then((data) => {
        if (!mounted) return;
        if (Array.isArray(data.products) && data.products.length > 0) {
          setProducts(data.products);
        }
        setModulesCount(data.modulesCount ?? 30);
      })
      .catch(() => {
        if (mounted) setProducts(PUBLIC_CATALOG_PRODUCTS);
      })
      .finally(() => {
        if (mounted) setLoading(false);
      });
    return () => {
      mounted = false;
    };
  }, []);

  const handleInquirySubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setSubmitResult(null);
    try {
      const res = await fetch('/api/public/inquiries', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          fullName,
          companyName,
          email,
          countryCode,
          productSlug,
          deploymentPreference,
          message,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Could not submit inquiry.');
      }
      setSubmitResult({
        ok: true,
        text: data.id
          ? `Inquiry #${data.id} logged directly to SAMGROVE Operations.`
          : data.message || 'Inquiry logged directly to SAMGROVE Operations.',
      });
      setFullName('');
      setCompanyName('');
      setEmail('');
      setMessage('');
    } catch (err) {
      setSubmitResult({
        ok: false,
        text: err instanceof Error ? err.message : 'Submission error.',
      });
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#090B10] text-slate-100">
      {/* Hero Section */}
      <section className="mx-auto max-w-7xl px-6 pb-16 pt-10 lg:pt-14">
        <div className="mb-6 flex flex-wrap items-center justify-between gap-4 border-b border-white/[0.06] pb-4">
          <p className="text-xs font-medium text-slate-400">{copy.hero.eyebrow}</p>
          <div className="flex items-center gap-3">
            <div className="flex items-center rounded-lg border border-white/10 bg-[#0E121B] p-0.5">
              <button
                type="button"
                onClick={() => setLocale('en')}
                className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                  locale === 'en' ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-white'
                }`}
              >
                EN
              </button>
              <button
                type="button"
                onClick={() => setLocale('bn')}
                className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                  locale === 'bn' ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-white'
                }`}
              >
                বাংলা
              </button>
            </div>
            <div className="flex items-center rounded-lg border border-white/10 bg-[#0E121B] p-0.5">
              <button
                type="button"
                onClick={() => setCurrency('BDT')}
                className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                  currency === 'BDT' ? 'bg-emerald-600 text-white' : 'text-slate-400 hover:text-white'
                }`}
              >
                BDT ৳
              </button>
              <button
                type="button"
                onClick={() => setCurrency('USD')}
                className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                  currency === 'USD' ? 'bg-emerald-600 text-white' : 'text-slate-400 hover:text-white'
                }`}
              >
                USD $
              </button>
            </div>
          </div>
        </div>

        <div className="grid grid-cols-1 items-stretch gap-10 lg:grid-cols-12">
          <div className="flex min-w-0 flex-col justify-between lg:col-span-6">
            <div>
              <p className="text-sm font-medium text-blue-400">{copy.attribution}</p>
              <h1
                className="mt-4 font-display text-4xl font-bold leading-[1.08] tracking-tight text-white sm:text-5xl"
                style={{ textWrap: 'balance' }}
              >
                {copy.hero.headline}
              </h1>
              <p className="mt-5 max-w-xl text-base leading-relaxed text-slate-300">
                {copy.hero.subheadline}
              </p>

              <div className="mt-8 flex flex-wrap items-center gap-4">
                <Link
                  to="/products"
                  className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-5 py-3 text-sm font-semibold text-white transition-colors hover:bg-blue-500"
                >
                  {copy.hero.primaryCta}
                  <ArrowRight className="h-4 w-4" />
                </Link>
                <Link
                  to="/licensing"
                  className="inline-flex items-center gap-2 rounded-lg border border-white/15 bg-[#131824] px-5 py-3 text-sm font-semibold text-slate-200 transition-colors hover:border-white/30 hover:text-white"
                >
                  {copy.hero.secondaryCta}
                </Link>
              </div>
            </div>

            <div className="mt-10 grid grid-cols-3 gap-4 border-t border-white/[0.08] pt-6">
              <div>
                <p className="font-mono text-2xl font-semibold text-white tabular-nums">
                  {modulesCount}
                </p>
                <p className="mt-1 text-xs text-slate-400">Configurable Modules</p>
              </div>
              <div>
                <p className="font-mono text-2xl font-semibold text-white tabular-nums">4</p>
                <p className="mt-1 text-xs text-slate-400">Core Software Products</p>
              </div>
              <div>
                <p className="font-mono text-2xl font-semibold text-white tabular-nums">30d</p>
                <p className="mt-1 text-xs text-slate-400">Max Offline JWS Grace</p>
              </div>
            </div>
          </div>

          <div className="h-[380px] min-w-0 sm:h-[440px] lg:col-span-6 lg:h-[520px]">
            <Suspense
              fallback={
                <div className="flex h-full items-center justify-center rounded-xl border border-white/10 bg-[#0E121B] text-sm text-slate-400">
                  Loading interactive 3D ecosystem…
                </div>
              }
            >
              <EcosystemHeroCanvas onSelectProduct={setFocusedNode} />
            </Suspense>
          </div>
        </div>

        {focusedNode !== 'overview' && (
          <div className="mt-4 flex items-center justify-between rounded-lg border border-white/10 bg-[#0E121B] px-4 py-2.5 text-xs text-slate-300">
            <span>
              3D Inspector focused on <strong className="text-white">{focusedNode}</strong>
            </span>
            <Link
              to={`/products/${focusedNode}`}
              className="font-semibold text-blue-400 hover:text-blue-300"
            >
              Inspect {focusedNode} specification →
            </Link>
          </div>
        )}
      </section>

      {/* Architectural Pillars */}
      <section className="border-t border-white/[0.06] bg-[#0C0F17] py-16">
        <div className="mx-auto max-w-7xl px-6">
          <div className="max-w-2xl">
            <h2 className="font-display text-2xl font-semibold tracking-tight text-white sm:text-3xl">
              {copy.sections.foundationTitle}
            </h2>
            <p className="mt-3 text-sm leading-relaxed text-slate-400">
              Built as a modular monolith with server-enforced tenant boundaries, independent software licensing, and multi-domain storefront extensibility.
            </p>
          </div>

          <div className="mt-10 grid gap-6 md:grid-cols-3">
            <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-6">
              <Layers className="h-5 w-5 text-blue-400" />
              <h3 className="mt-4 font-display text-lg font-semibold text-white">
                01. Multi-Tenant PostgreSQL Isolation
              </h3>
              <p className="mt-2 text-sm leading-relaxed text-slate-300">
                Platform Owner console, SAMGROVE Primary Operations tenant, and isolated External Company tenants operate on strict server-side RBAC and PostgreSQL Row Level Security policies.
              </p>
            </div>

            <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-6">
              <ShieldCheck className="h-5 w-5 text-violet-400" />
              <h3 className="mt-4 font-display text-lg font-semibold text-white">
                02. Central Licensing Authority
              </h3>
              <p className="mt-2 text-sm leading-relaxed text-slate-300">
                Asymmetric Ed25519 JWS entitlement tokens govern Cloud and Self-Hosted installations, branch limits, domain transfers, and up to 30 days of offline grace without deleting customer data.
              </p>
            </div>

            <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-6">
              <Globe2 className="h-5 w-5 text-emerald-400" />
              <h3 className="mt-4 font-display text-lg font-semibold text-white">
                03. Bangladesh & Global Readiness
              </h3>
              <p className="mt-2 text-sm leading-relaxed text-slate-300">
                Native Bangla and English support, BDT and USD pricing, country-aware tenant configuration, and honest DNS verification before any custom domain or SSL state is marked active.
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* Product Suite Showcase */}
      <section className="border-t border-white/[0.06] py-16">
        <div className="mx-auto max-w-7xl px-6">
          <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
            <div>
              <h2 className="font-display text-2xl font-semibold tracking-tight text-white sm:text-3xl">
                {copy.sections.productsTitle}
              </h2>
              <p className="mt-2 max-w-2xl text-sm text-slate-400">
                {copy.sections.productsSubtitle}
              </p>
            </div>
            <Link
              to="/products"
              className="text-sm font-semibold text-blue-400 hover:text-blue-300 whitespace-nowrap"
            >
              View full catalog →
            </Link>
          </div>

          {loading ? (
            <div className="mt-8 grid gap-6 md:grid-cols-2">
              {[0, 1, 2, 3].map((idx) => (
                <div
                  key={idx}
                  className="h-72 animate-pulse rounded-xl border border-white/[0.06] bg-[#131824]"
                />
              ))}
            </div>
          ) : (
            <div className="mt-8 grid gap-6 md:grid-cols-2">
              {products.map((product) => (
                <article
                  key={product.id}
                  className="flex flex-col justify-between rounded-xl border border-white/[0.08] bg-[#131824] p-6 transition-colors hover:border-blue-500/40"
                >
                  <div>
                    <div className="flex flex-wrap items-start justify-between gap-4">
                      <div className="min-w-0 flex-1">
                        <p className="text-xs text-slate-400">
                          {product.category} · {product.supportedDeploymentTypes.join(' & ')}
                        </p>
                        <h3 className="mt-1.5 font-display text-2xl font-bold text-white">
                          {product.name}
                        </h3>
                        <p className="mt-0.5 text-sm font-medium text-blue-400">
                          {locale === 'bn' ? product.taglineBn : product.tagline}
                        </p>
                      </div>
                      <div className="shrink-0">
                        <BrandSlot name={product.name} assetUrl={product.logoSlotUrl} kind="logo" />
                      </div>
                    </div>

                    <p className="mt-4 text-sm leading-relaxed text-slate-300">
                      {locale === 'bn' ? product.descriptionBn : product.description}
                    </p>
                  </div>

                  <div className="mt-6 flex items-center justify-between border-t border-white/[0.06] pt-4">
                    <div>
                      <span className="text-xs text-slate-400">Starting Annual / Hybrid</span>
                      <p className="font-mono text-base font-semibold text-white tabular-nums">
                        {product.slug === 'campus-suite' ? 'Custom Pricing - Contact for Price' : product.isFallback ? 'Contact for Price' : formatPrice(product.basePricingBdt, product.basePricingUsd) + ' / mo eq.'}
                      </p>
                    </div>
                    <Link
                      to={`/products/${product.slug}`}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-white/15 px-3.5 py-2 text-xs font-semibold text-white transition-colors hover:bg-white/5"
                    >
                      Specifications
                      <ArrowRight className="h-3.5 w-3.5" />
                    </Link>
                  </div>
                </article>
              ))}
            </div>
          )}
        </div>
      </section>

      {/* Enterprise Provisioning & Licensing Request Form */}
      <section className="border-t border-white/[0.06] bg-[#0C0F17] py-16">
        <div className="mx-auto grid max-w-7xl gap-10 px-6 lg:grid-cols-12">
          <div className="lg:col-span-5">
            <h2 className="font-display text-2xl font-semibold tracking-tight text-white sm:text-3xl">
              {copy.sections.inquiryTitle}
            </h2>
            <p className="mt-3 text-sm leading-relaxed text-slate-300">
              Requests are recorded in the SAMGROVE Primary Operations workspace only after the server confirms a successful database write. If the service is unavailable, the form will report that the request was not submitted.
            </p>
            <ul className="mt-6 space-y-2.5 text-sm text-slate-300">
              <li className="flex items-center gap-2">
                <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />
                <span>Dedicated external tenant or hybrid licensing</span>
              </li>
              <li className="flex items-center gap-2">
                <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />
                <span>Cloud SaaS or client-hosted Self-Hosted deployment</span>
              </li>
              <li className="flex items-center gap-2">
                <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />
                <span>Separate perpetual software usage vs update/support terms</span>
              </li>
            </ul>
          </div>

          <form
            onSubmit={handleInquirySubmit}
            className="rounded-xl border border-white/[0.08] bg-[#131824] p-6 lg:col-span-7"
          >
            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="inq-name" className="block text-xs font-medium text-slate-300">
                  Full Name
                </label>
                <input
                  id="inq-name"
                  type="text"
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Tanvir Rahman"
                  className="mt-1.5 w-full rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-sm text-white placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="inq-company" className="block text-xs font-medium text-slate-300">
                  Organization / Company
                </label>
                <input
                  id="inq-company"
                  type="text"
                  required
                  value={companyName}
                  onChange={(e) => setCompanyName(e.target.value)}
                  placeholder="Bengal Logistics Ltd."
                  className="mt-1.5 w-full rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-sm text-white placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="inq-email" className="block text-xs font-medium text-slate-300">
                  Work Email
                </label>
                <input
                  id="inq-email"
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="ops@company.com"
                  className="mt-1.5 w-full rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-sm text-white placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="inq-country" className="block text-xs font-medium text-slate-300">
                  Primary Country
                </label>
                <select
                  id="inq-country"
                  value={countryCode}
                  onChange={(e) => setCountryCode(e.target.value)}
                  className="mt-1.5 w-full rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-sm text-white focus:border-blue-500 focus:outline-none"
                >
                  <option value="BD">Bangladesh (BD · BDT)</option>
                  <option value="SG">Singapore (SG · USD)</option>
                  <option value="AE">United Arab Emirates (AE · USD)</option>
                  <option value="GB">United Kingdom (GB · USD)</option>
                  <option value="US">United States (US · USD)</option>
                </select>
              </div>
              <div>
                <label htmlFor="inq-product" className="block text-xs font-medium text-slate-300">
                  Software Product
                </label>
                <select
                  id="inq-product"
                  value={productSlug}
                  onChange={(e) => setProductSlug(e.target.value)}
                  className="mt-1.5 w-full rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-sm text-white focus:border-blue-500 focus:outline-none"
                >
                  <option value="bikribolt">BikriBolt — eCommerce Management</option>
                  <option value="campus-suite">Campus Suite — Education Management</option>
                  <option value="bohor">Bohor — Fleet & Transport Management</option>
                  <option value="sebakit">Sebakit — Clinic & Healthcare Management</option>
                  <option value="platform-tenant">SAMGROVE Multi-Tenant Platform</option>
                </select>
              </div>
              <div>
                <label htmlFor="inq-deploy" className="block text-xs font-medium text-slate-300">
                  Deployment Architecture
                </label>
                <select
                  id="inq-deploy"
                  value={deploymentPreference}
                  onChange={(e) =>
                    setDeploymentPreference(e.target.value as 'cloud' | 'self_hosted' | 'hybrid')
                  }
                  className="mt-1.5 w-full rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-sm text-white focus:border-blue-500 focus:outline-none"
                >
                  <option value="cloud">SAMGROVE Cloud SaaS</option>
                  <option value="self_hosted">Client-Hosted Self-Hosted</option>
                  <option value="hybrid">Hybrid Cloud + Branch Nodes</option>
                </select>
              </div>
            </div>

            <div className="mt-4">
              <label htmlFor="inq-message" className="block text-xs font-medium text-slate-300">
                Deployment Scope & Branch Requirements
              </label>
              <textarea
                id="inq-message"
                required
                rows={3}
                value={message}
                onChange={(e) => setMessage(e.target.value)}
                placeholder="Describe branch count, domain topology, and required modules..."
                className="mt-1.5 w-full rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-sm text-white placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
              />
            </div>

            {submitResult && (
              <div
                role="status"
                className={`mt-4 rounded-lg border px-3.5 py-2.5 text-xs font-medium ${
                  submitResult.ok
                    ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200'
                    : 'border-red-500/40 bg-red-500/10 text-red-200'
                }`}
              >
                {submitResult.text}
              </div>
            )}

            <div className="mt-5 flex justify-end">
              <button
                type="submit"
                disabled={submitting}
                className="rounded-lg bg-blue-600 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-blue-500 disabled:opacity-50"
              >
                {submitting ? 'Submitting...' : copy.sections.inquirySubmit}
              </button>
            </div>
          </form>
        </div>
      </section>
    </div>
  );
};
