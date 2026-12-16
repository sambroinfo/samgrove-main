import React, { useState } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { Menu, X } from 'lucide-react';
import { useLocale } from '../../context/LocaleContext';

export const SiteHeader: React.FC = () => {
  const { copy } = useLocale();
  const location = useLocation();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [logoError, setLogoError] = useState(false);

  const navItems = [
    { label: copy.nav.ecosystem, to: '/' },
    { label: copy.nav.products, to: '/products' },
    { label: copy.nav.licensing, to: '/licensing' },
    { label: copy.nav.architecture, to: '/architecture' },
  ];

  return (
    <header className="sticky top-0 z-40 border-b border-white/[0.08] bg-[#090B10]/95 backdrop-blur-xl">
      <div className="mx-auto flex max-w-7xl items-center justify-between gap-8 px-6 py-3.5">
        {/* Zone 1: Single clean brand mark */}
        <Link
          to="/"
          aria-label="SAMGROVE Home"
          className="inline-flex shrink-0 items-center rounded-lg bg-white px-3 py-1.5 shadow-sm ring-1 ring-white/20 transition-opacity hover:opacity-95 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-500"
        >
          {!logoError ? (
            <img
              src="/assets/aistudio/samgrove_logo_whiteBG_5fe220cb.png"
              alt="SAMGROVE — Building Technology That Grows"
              referrerPolicy="no-referrer"
              onError={() => setLogoError(true)}
              className="block h-8 w-auto object-contain sm:h-9"
            />
          ) : (
            <span className="px-1 font-display text-lg font-bold tracking-tight text-slate-950 whitespace-nowrap">
              SAMGROVE
            </span>
          )}
        </Link>

        {/* Zone 2: 4 concise single-line text nav links */}
        <nav className="hidden md:flex items-center gap-7 text-sm font-medium text-slate-300">
          {navItems.map((item) => {
            const active =
              item.to === '/'
                ? location.pathname === '/'
                : location.pathname.startsWith(item.to);
            return (
              <Link
                key={item.to}
                to={item.to}
                className={`whitespace-nowrap shrink-0 transition-colors hover:text-white ${
                  active ? 'text-white underline decoration-blue-500 underline-offset-8' : ''
                }`}
              >
                {item.label}
              </Link>
            );
          })}
        </nav>

        {/* Zone 3: Single primary action */}
        <div className="flex items-center gap-3 shrink-0">
          <Link
            to="/console"
            className="hidden sm:inline-flex items-center justify-center rounded-lg bg-blue-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-blue-500 whitespace-nowrap shrink-0"
          >
            {copy.nav.console}
          </Link>
          <button
            type="button"
            aria-label={mobileOpen ? 'Close navigation menu' : 'Open navigation menu'}
            onClick={() => setMobileOpen((prev) => !prev)}
            className="inline-flex h-10 w-10 items-center justify-center rounded-lg border border-white/10 bg-white/[0.03] text-slate-200 transition-colors hover:bg-white/[0.08] md:hidden"
          >
            {mobileOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
          </button>
        </div>
      </div>

      {mobileOpen && (
        <div className="border-t border-white/10 bg-[#0E121B] px-6 py-4 md:hidden">
          <nav className="flex flex-col gap-3">
            {navItems.map((item) => (
              <Link
                key={item.to}
                to={item.to}
                onClick={() => setMobileOpen(false)}
                className="py-1.5 text-sm font-medium text-slate-200 hover:text-white"
              >
                {item.label}
              </Link>
            ))}
            <Link
              to="/console"
              onClick={() => setMobileOpen(false)}
              className="mt-2 inline-flex justify-center rounded-lg bg-blue-600 px-4 py-2.5 text-sm font-semibold text-white"
            >
              {copy.nav.console}
            </Link>
          </nav>
        </div>
      )}
    </header>
  );
};
