import React, { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, Boxes, Clock3, Sparkles } from 'lucide-react';
import { BrandSlot } from '../components/BrandSlot';
import { useLocale } from '../context/LocaleContext';

type LifecycleStatus = 'published' | 'development' | 'upcoming';

interface ProductSummary {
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
  features: string[];
  modules: string[];
  supportedDeploymentTypes: string[];
  status?: string;
  lifecycleStatus?: string;
  published?: boolean;
}

const getLifecycleStatus = (product: ProductSummary): LifecycleStatus => {
  const value = (product.lifecycleStatus || product.status || '').toLowerCase().replace(/[\s-]+/g, '_');
  if (['upcoming', 'planned', 'coming_soon', 'configurable_slot'].includes(value)) return 'upcoming';
  if (['development', 'under_development', 'in_development', 'beta', 'building'].includes(value)) return 'development';
  return 'published';
};

const lifecycle = [
  { key: 'published' as const, label: 'Available now', eyebrow: 'PUBLISHED', description: 'Products available for enquiries, licensing and deployment.', icon: Boxes },
  { key: 'development' as const, label: 'Under development', eyebrow: 'IN DEVELOPMENT', description: 'Products currently being designed and engineered.', icon: Clock3 },
  { key: 'upcoming' as const, label: 'Coming soon', eyebrow: 'UPCOMING', description: 'Planned products in the expanding SAMGROVE portfolio.', icon: Sparkles },
];

export const ProductsPage: React.FC = () => {
  const { locale, formatPrice } = useLocale();
  const [products, setProducts] = useState<ProductSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState(false);
  const [categoryFilter, setCategoryFilter] = useState('all');
  const [statusFilter, setStatusFilter] = useState<'all' | LifecycleStatus>('all');

  useEffect(() => {
    let active = true;
    fetch('/api/public/catalog')
      .then((res) => {
        if (!res.ok) throw new Error('Catalog request failed');
        return res.json();
      })
      .then((data) => {
        if (!active) return;
        setProducts(Array.isArray(data.products) ? data.products : []);
        setLoadError(false);
      })
      .catch(() => {
        if (active) {
          setProducts([]);
          setLoadError(true);
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => { active = false; };
  }, []);

  const categories = useMemo(() => ['all', ...Array.from(new Set(products.map((p) => p.category).filter(Boolean)))], [products]);
  const filtered = products.filter((product) =>
    (categoryFilter === 'all' || product.category === categoryFilter) &&
    (statusFilter === 'all' || getLifecycleStatus(product) === statusFilter),
  );

  return (
    <div className="min-h-screen">
      <section className="border-b border-white/[0.08] bg-[radial-gradient(ellipse_at_top,rgba(37,99,235,0.13),transparent_55%)]">
        <div className="mx-auto max-w-7xl px-6 pb-12 pt-14 sm:pt-20">
          <p className="text-xs font-semibold uppercase tracking-[0.22em] text-blue-400">SAMGROVE software portfolio</p>
          <div className="mt-4 flex flex-col justify-between gap-6 lg:flex-row lg:items-end">
            <div className="max-w-3xl">
              <h1 className="font-display text-4xl font-bold tracking-tight text-white sm:text-5xl">Purpose-built software.<br /><span className="text-slate-400">One connected ecosystem.</span></h1>
              <p className="mt-5 max-w-2xl text-sm leading-relaxed text-slate-300 sm:text-base">Explore operational software from SAMGROVE, the technology brand of SR Tech &amp; Communication. See what is available today and what is on the roadmap.</p>
            </div>
            <div className="rounded-xl border border-white/10 bg-[#111722]/80 px-5 py-4">
              <p className="text-[10px] font-semibold uppercase tracking-[0.18em] text-slate-500">Distribution &amp; sales</p>
              <p className="mt-1 text-sm font-semibold text-white">SR Tech &amp; Communication</p>
              <p className="mt-1 text-xs text-slate-400">Bangladesh · International enquiries</p>
            </div>
          </div>
          <div className="mt-10 grid gap-3 sm:grid-cols-3">
            {lifecycle.map((item) => {
              const Icon = item.icon;
              const count = products.filter((product) => getLifecycleStatus(product) === item.key).length;
              return <button key={item.key} type="button" onClick={() => setStatusFilter(statusFilter === item.key ? 'all' : item.key)} className={`rounded-xl border p-4 text-left transition-colors ${statusFilter === item.key ? 'border-blue-400/50 bg-blue-500/10' : 'border-white/[0.08] bg-[#111722]/70 hover:border-white/20'}`}>
                <div className="flex items-center justify-between"><span className="text-[10px] font-semibold tracking-[0.18em] text-slate-400">{item.eyebrow}</span><Icon className="h-4 w-4 text-blue-400" /></div>
                <p className="mt-2 font-display text-2xl font-semibold text-white">{String(count).padStart(2, '0')}</p>
                <p className="mt-1 text-xs text-slate-400">{item.label}</p>
              </button>;
            })}
          </div>
        </div>
      </section>

      <section className="mx-auto max-w-7xl px-6 py-10">
        <div className="flex flex-col gap-4 border-b border-white/[0.08] pb-5 sm:flex-row sm:items-center sm:justify-between">
          <div><h2 className="font-display text-xl font-semibold text-white">Browse products</h2><p className="mt-1 text-xs text-slate-400">Product availability is shown separately from the development roadmap.</p></div>
          <div className="flex flex-wrap gap-2">
            <button type="button" onClick={() => setStatusFilter('all')} className={`rounded-lg border px-3 py-2 text-xs font-medium ${statusFilter === 'all' ? 'border-blue-500 bg-blue-600 text-white' : 'border-white/10 text-slate-300 hover:text-white'}`}>All stages</button>
            {categories.map((cat) => <button key={cat} type="button" onClick={() => setCategoryFilter(cat)} className={`rounded-lg border px-3 py-2 text-xs font-medium ${categoryFilter === cat ? 'border-white/25 bg-white/10 text-white' : 'border-white/10 text-slate-400 hover:text-white'}`}>{cat === 'all' ? 'All categories' : cat}</button>)}
          </div>
        </div>

        {loading ? (
          <div className="mt-8 grid gap-5 md:grid-cols-2">{[0, 1, 2, 3].map((i) => <div key={i} className="h-72 animate-pulse rounded-2xl border border-white/[0.06] bg-[#111722]" />)}</div>
        ) : filtered.length === 0 ? (
          <div className="mt-8 rounded-2xl border border-white/10 bg-[#111722] px-6 py-12 text-center">
            <Boxes className="mx-auto h-8 w-8 text-slate-500" />
            <h3 className="mt-4 font-display text-xl font-semibold text-white">{loadError ? 'Catalog temporarily unavailable' : 'No products in this view yet'}</h3>
            <p className="mx-auto mt-2 max-w-lg text-sm text-slate-400">{loadError ? 'The product catalog could not be reached right now. Please contact SR Tech & Communication for current product information.' : 'Try another lifecycle stage or category. New product announcements will appear here.'}</p>
            {loadError && <button type="button" onClick={() => window.location.reload()} className="mt-5 rounded-lg border border-white/15 px-4 py-2 text-xs font-semibold text-white hover:bg-white/5">Reload catalog</button>}
          </div>
        ) : (
          <div className="mt-8 grid gap-5 md:grid-cols-2">
            {filtered.map((product) => {
              const status = getLifecycleStatus(product);
              const stage = lifecycle.find((item) => item.key === status)!;
              return <article key={product.id} className="group flex min-w-0 flex-col overflow-hidden rounded-2xl border border-white/[0.08] bg-[#111722] transition-all duration-300 hover:-translate-y-1 hover:border-blue-400/40">
                <div className="relative flex min-h-32 items-center justify-between gap-4 overflow-hidden border-b border-white/[0.06] bg-[radial-gradient(ellipse_at_80%_20%,rgba(59,130,246,0.16),transparent_60%)] px-6 py-5">
                  <div><p className="text-[10px] font-semibold tracking-[0.18em] text-slate-500">{product.category}</p><p className="mt-2 inline-flex items-center gap-2 text-[10px] font-semibold tracking-wider text-slate-300"><span className={`h-1.5 w-1.5 rounded-full ${status === 'published' ? 'bg-emerald-400' : status === 'development' ? 'bg-amber-400' : 'bg-violet-400'}`} />{stage.eyebrow}</p></div>
                  <BrandSlot name={product.name} assetUrl={product.logoSlotUrl} kind="logo" />
                </div>
                <div className="flex flex-1 flex-col p-6">
                  <h2 className="font-display text-2xl font-bold text-white">{product.name}</h2>
                  <p className="mt-1 text-sm font-medium text-blue-400">{locale === 'bn' ? product.taglineBn : product.tagline}</p>
                  <p className="mt-4 text-sm leading-relaxed text-slate-300">{locale === 'bn' ? product.descriptionBn : product.description}</p>
                  {product.features?.length > 0 && <ul className="mt-4 space-y-1.5 text-xs text-slate-400">{product.features.slice(0, 3).map((feature) => <li key={feature}>• {feature}</li>)}</ul>}
                  <div className="mt-auto flex flex-wrap items-end justify-between gap-3 border-t border-white/[0.08] pt-5">
                    <div><p className="text-[10px] uppercase tracking-wider text-slate-500">{status === 'published' ? 'License pricing' : 'Product stage'}</p><p className="mt-1 text-sm font-semibold text-white">{status === 'published' ? (product.basePricingBdt > 0 || product.basePricingUsd > 0 ? formatPrice(product.basePricingBdt, product.basePricingUsd) : 'Custom pricing · Contact us') : status === 'development' ? 'Under active development' : 'Planned release'}</p></div>
                    <Link to={`/products/${product.slug}`} className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2.5 text-xs font-semibold text-white transition-colors hover:bg-blue-500">View details <ArrowRight className="h-3.5 w-3.5" /></Link>
                  </div>
                </div>
              </article>;
            })}
          </div>
        )}
      </section>
    </div>
  );
};
