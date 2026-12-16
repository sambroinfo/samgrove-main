import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight } from 'lucide-react';
import { BrandSlot } from '../components/BrandSlot';
import { useLocale } from '../context/LocaleContext';
import { PUBLIC_CATALOG_PRODUCTS } from '../domain/productCatalog.ts';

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
  isFallback?: boolean;
}

export const ProductsPage: React.FC = () => {
  const { locale, formatPrice } = useLocale();
  const [products, setProducts] = useState<ProductSummary[]>(PUBLIC_CATALOG_PRODUCTS);
  const [loading, setLoading] = useState(false);
  const [categoryFilter, setCategoryFilter] = useState<string>('all');

  useEffect(() => {
    fetch('/api/public/catalog')
      .then(async (res) => {
        if (!res.ok) throw new Error('Live catalog is unavailable.');
        return res.json();
      })
      .then((data) => {
        if (Array.isArray(data.products) && data.products.length > 0) {
          setProducts(data.products);
        }
      })
      .catch(() => setProducts(PUBLIC_CATALOG_PRODUCTS))
      .finally(() => setLoading(false));
  }, []);

  const categories = ['all', ...Array.from(new Set(products.map((p) => p.category)))];
  const filtered =
    categoryFilter === 'all' ? products : products.filter((p) => p.category === categoryFilter);

  return (
    <div className="mx-auto max-w-7xl px-6 py-12">
      <div className="border-b border-white/[0.08] pb-8">
        <div>
          <p className="text-xs font-medium text-blue-400">
            SAMGROVE — A Technology Brand of SR Tech & Communication
          </p>
          <h1 className="mt-2 font-display text-3xl font-bold tracking-tight text-white sm:text-4xl">
            Software Product Catalog
          </h1>
          <p className="mt-2 max-w-2xl text-sm text-slate-300">
            Commercial SaaS and self-hosted software systems governed by the SAMGROVE Central Licensing Authority. Future catalog slots remain configurable without inventing placeholder products.
          </p>
        </div>

        <div className="mt-6 flex flex-wrap gap-2">
          {categories.map((cat) => (
            <button
              key={cat}
              type="button"
              onClick={() => setCategoryFilter(cat)}
              className={`whitespace-nowrap rounded-lg border px-3.5 py-1.5 text-xs font-medium transition-colors ${
                categoryFilter === cat
                  ? 'border-blue-500 bg-blue-600 text-white'
                  : 'border-white/10 bg-[#0E121B] text-slate-300 hover:border-white/25 hover:text-white'
              }`}
            >
              {cat === 'all' ? 'All Products' : cat}
            </button>
          ))}
        </div>
      </div>

      {loading ? (
        <div className="mt-8 grid gap-6 md:grid-cols-2">
          {[0, 1, 2, 3].map((i) => (
            <div key={i} className="h-80 animate-pulse rounded-xl bg-[#131824]" />
          ))}
        </div>
      ) : (
        <div className="mt-8 grid gap-8 md:grid-cols-2">
          {filtered.map((product) => (
            <article
              key={product.id}
              className="flex flex-col justify-between rounded-xl border border-white/[0.08] bg-[#131824] p-6"
            >
              <div>
                <BrandSlot
                  name={product.name}
                  assetUrl={product.screenshotSlotUrl}
                  kind="screenshot"
                />
                <div className="mt-5 flex items-start justify-between gap-4">
                  <div>
                    <p className="text-xs text-slate-400">
                      {product.category} · {product.supportedDeploymentTypes.join(' / ')}
                    </p>
                    <h2 className="mt-1 font-display text-2xl font-bold text-white">
                      {product.name}
                    </h2>
                    <p className="text-sm font-medium text-blue-400">
                      {locale === 'bn' ? product.taglineBn : product.tagline}
                    </p>
                  </div>
                  <BrandSlot name={product.name} assetUrl={product.logoSlotUrl} kind="logo" />
                </div>

                <p className="mt-4 text-sm leading-relaxed text-slate-300">
                  {locale === 'bn' ? product.descriptionBn : product.description}
                </p>

                <ul className="mt-4 space-y-1.5 text-xs text-slate-400">
                  {product.features.slice(0, 3).map((feat) => (
                    <li key={feat}>· {feat}</li>
                  ))}
                </ul>
              </div>

              <div className="mt-6 flex items-center justify-between border-t border-white/[0.06] pt-4">
                <div>
                  <span className="text-xs text-slate-400">Base License</span>
                  <p className="font-mono text-base font-semibold text-white tabular-nums">
                    {product.slug === 'campus-suite' ? 'Custom Pricing - Contact for Price' : product.isFallback ? 'Contact for Price' : formatPrice(product.basePricingBdt, product.basePricingUsd) + ' / mo eq.'}
                  </p>
                </div>
                <Link
                  to={`/products/${product.slug}`}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500"
                >
                  Open Details
                  <ArrowRight className="h-3.5 w-3.5" />
                </Link>
              </div>
            </article>
          ))}
        </div>
      )}
    </div>
  );
};
