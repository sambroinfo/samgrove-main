import React from 'react';
import { Link, NavLink, Route, Routes } from 'react-router-dom';
import { Building2, KeyRound, LogIn, LogOut, ShieldCheck } from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { canAccessLicensingAuthority } from '../../domain/tenantContext';
import { PlatformOwnerView } from './PlatformOwnerView';
import { TenantOperationsView } from './TenantOperationsView';
import { CentralLicensingView } from './CentralLicensingView';

export const ConsoleShell: React.FC = () => {
  const { firebaseUser, actor, loading, error, signIn, signOut } = useAuth();
  const hasLicensingAccess = canAccessLicensingAuthority(actor, 'licensing:read');

  if (loading) {
    return (
      <div className="mx-auto max-w-4xl px-6 py-16 text-center text-sm text-slate-400">
        Verifying authenticated session...
      </div>
    );
  }

  if (!firebaseUser || !actor) {
    return (
      <div className="mx-auto max-w-xl px-6 py-16">
        <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-8">
          <p className="text-xs font-medium text-blue-400">
            SAMGROVE Multi-Tenant & Licensing Governance
          </p>
          <h1 className="mt-2 font-display text-2xl font-bold text-white">
            Sign in to Administrative Console
          </h1>
          <p className="mt-3 text-sm leading-relaxed text-slate-300">
            Platform Owner administration, SAMGROVE Primary Tenant operations, and the Central Licensing Authority enforce Firebase ID Token verification and server-side RBAC on every API request.
          </p>

          {error && (
            <div className="mt-4 rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-200">
              {error}
            </div>
          )}

          <div className="mt-6 flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={() => void signIn()}
              className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-5 py-2.5 text-sm font-semibold text-white hover:bg-blue-500"
            >
              <LogIn className="h-4 w-4" />
              Sign in with Google
            </button>
            <Link
              to="/licensing"
              className="rounded-lg border border-white/15 px-4 py-2.5 text-sm font-medium text-slate-300 hover:text-white"
            >
              Open Public JWS Verifier
            </Link>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-7xl px-6 py-8">
      <div className="grid gap-8 lg:grid-cols-12">
        {/* 260px Sidebar Navigation */}
        <aside className="lg:col-span-3">
          <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-4">
            <div className="border-b border-white/[0.08] pb-4">
              <p className="text-xs font-semibold text-white truncate">{actor.email}</p>
              <p className="mt-0.5 text-[11px] text-slate-400">
                {actor.isPlatformOwner
                  ? 'Platform Owner · Global Admin'
                  : hasLicensingAccess
                    ? 'Licensing Officer · Central Authority'
                    : 'Tenant Member'}
              </p>
            </div>

            <nav className="mt-4 space-y-1">
              <NavLink
                to="/console"
                end
                className={({ isActive }) =>
                  `flex items-center gap-2.5 rounded-lg px-3 py-2 text-xs font-medium transition-colors ${
                    isActive
                      ? 'bg-blue-600 text-white'
                      : 'text-slate-300 hover:bg-white/5 hover:text-white'
                  }`
                }
              >
                <ShieldCheck className="h-4 w-4" />
                Platform Owner Console
              </NavLink>
              <NavLink
                to="/console/tenant"
                className={({ isActive }) =>
                  `flex items-center gap-2.5 rounded-lg px-3 py-2 text-xs font-medium transition-colors ${
                    isActive
                      ? 'bg-blue-600 text-white'
                      : 'text-slate-300 hover:bg-white/5 hover:text-white'
                  }`
                }
              >
                <Building2 className="h-4 w-4" />
                SAMGROVE / Tenant Ops
              </NavLink>
              <NavLink
                to="/console/licensing"
                className={({ isActive }) =>
                  `flex items-center gap-2.5 rounded-lg px-3 py-2 text-xs font-medium transition-colors ${
                    isActive
                      ? 'bg-blue-600 text-white'
                      : 'text-slate-300 hover:bg-white/5 hover:text-white'
                  }`
                }
              >
                <KeyRound className="h-4 w-4" />
                Central Licensing Authority
              </NavLink>
            </nav>

            <button
              type="button"
              onClick={() => void signOut()}
              className="mt-6 flex w-full items-center justify-center gap-2 rounded-lg border border-white/10 py-2 text-xs font-medium text-slate-300 hover:bg-white/5 hover:text-white"
            >
              <LogOut className="h-3.5 w-3.5" />
              Sign Out
            </button>
          </div>
        </aside>

        {/* Main Console Content */}
        <div className="lg:col-span-9">
          <Routes>
            <Route index element={<PlatformOwnerView />} />
            <Route path="tenant" element={<TenantOperationsView />} />
            <Route path="licensing" element={<CentralLicensingView />} />
          </Routes>
        </div>
      </div>
    </div>
  );
};
