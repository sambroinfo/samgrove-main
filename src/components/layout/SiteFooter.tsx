import React from 'react';
import { Link } from 'react-router-dom';
import { useLocale } from '../../context/LocaleContext';

export const SiteFooter: React.FC = () => {
  const { copy, locale, currency, setLocale, setCurrency } = useLocale();

  return (
    <footer className="border-t border-white/[0.08] bg-[#090B10] py-12">
      <div className="mx-auto max-w-7xl px-6">
        <div className="grid gap-10 md:grid-cols-4">
          <div className="md:col-span-2">
            <p className="font-display text-lg font-bold tracking-tight text-white">SAMGROVE</p>\n            <p className="mt-1 text-[10px] font-semibold uppercase tracking-[0.16em] text-blue-400">A technology brand of SR Tech &amp; Communication</p>
            <p className="mt-2 max-w-md text-sm leading-relaxed text-slate-400">
              {copy.attribution}
            </p>
            <p className="mt-3 text-xs text-slate-500">
              Official product distribution &amp; sales through SR Tech &amp; Communication.\n            </p>\n            <p className="mt-2 text-xs text-slate-500">Primary Market: Bangladesh · International enquiries
            </p>
          </div>

          <div>
            <h3 className="text-xs font-semibold tracking-wider text-slate-400">Platform</h3>
            <ul className="mt-3 space-y-2 text-sm text-slate-300">
              <li>
                <Link to="/products" className="hover:text-white">
                  Software Catalog
                </Link>
              </li>
              <li>
                <Link to="/licensing" className="hover:text-white">
                  Central Licensing Authority
                </Link>
              </li>
              <li>
                <Link to="/architecture" className="hover:text-white">
                  Phase 01 Architecture
                </Link>
              </li>
              <li>
                <Link to="/console" className="hover:text-white">
                  Administrative Console
                </Link>
              </li>
            </ul>
          </div>

          <div>
            <h3 className="text-xs font-semibold tracking-wider text-slate-400">
              Locale & Currency
            </h3>
            <div className="mt-3 flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => setLocale('en')}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                  locale === 'en'
                    ? 'bg-blue-600 text-white'
                    : 'border border-white/10 text-slate-300 hover:text-white'
                }`}
              >
                English
              </button>
              <button
                type="button"
                onClick={() => setLocale('bn')}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                  locale === 'bn'
                    ? 'bg-blue-600 text-white'
                    : 'border border-white/10 text-slate-300 hover:text-white'
                }`}
              >
                বাংলা
              </button>
            </div>
            <div className="mt-2 flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => setCurrency('BDT')}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                  currency === 'BDT'
                    ? 'bg-emerald-600 text-white'
                    : 'border border-white/10 text-slate-300 hover:text-white'
                }`}
              >
                BDT (৳)
              </button>
              <button
                type="button"
                onClick={() => setCurrency('USD')}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                  currency === 'USD'
                    ? 'bg-emerald-600 text-white'
                    : 'border border-white/10 text-slate-300 hover:text-white'
                }`}
              >
                USD ($)
              </button>
            </div>
          </div>
        </div>

        <div className="mt-10 flex flex-col items-start justify-between gap-4 border-t border-white/[0.06] pt-6 text-xs text-slate-500 sm:flex-row sm:items-center">
          <p>© {new Date().getFullYear()} SR Tech & Communication. All rights reserved.</p>
          <p>Phase 01 Foundation · Multi-Tenant PostgreSQL + Ed25519 Central Licensing</p>
        </div>
      </div>
    </footer>
  );
};
