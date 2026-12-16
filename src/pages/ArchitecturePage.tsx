import React from 'react';

const PHASES = [
  {
    phase: 'Phase 01 (Current)',
    status: 'In Progress',
    scope:
      'Modular monolith foundation; 27-table PostgreSQL schema and forced RLS policies; Firebase Authentication + database-backed RBAC; Platform Owner console and SAMGROVE primary tenant; public website + 3D hero; four flagship product specifications; and Ed25519 Central Licensing Authority. Production database installation, runtime-secret provisioning, replay-safe RLS acceptance, and live API verification remain open gates.',
  },
  {
    phase: 'Phase 02 (Next)',
    status: 'Planned',
    scope:
      'Multi-theme storefront renderer, dynamic subdomain/custom domain edge routing, physical & digital commerce checkout, warehouse inventory, and order fulfillment workflows.',
  },
  {
    phase: 'Phase 03',
    status: 'Planned',
    scope:
      'Bangladesh & international payment gateway adapters (SSLCommerz/bKash/Stripe), courier shipping integrations, multi-vendor marketplace, reseller portal, and customer portal.',
  },
  {
    phase: 'Phase 04',
    status: 'Planned',
    scope:
      'Full CRM lead pipelines, HRM & payroll operations, double-entry finance/accounting ledgers, and tenant analytics.',
  },
  {
    phase: 'Phase 05',
    status: 'Planned',
    scope:
      'AI workflow automation, support helpdesk, voice/call-center operations, and campaign attribution.',
  },
  {
    phase: 'Phase 06',
    status: 'Planned',
    scope:
      'Enterprise dedicated DB extraction path, penetration testing, automated load testing, and production CI/CD runbooks.',
  },
];

export const ArchitecturePage: React.FC = () => {
  return (
    <div className="mx-auto max-w-6xl px-6 py-12">
      <div className="border-b border-white/[0.08] pb-8">
        <p className="text-xs font-medium text-blue-400">
          Engineering Decisions & Implementation Transparency
        </p>
        <h1 className="mt-2 font-display text-3xl font-bold tracking-tight text-white sm:text-4xl">
          SAMGROVE Phase 01 Architecture
        </h1>
        <p className="mt-3 max-w-3xl text-sm leading-relaxed text-slate-300">
          Modular monolith built on React 19, TypeScript, Tailwind CSS, Vite, Express, Drizzle ORM,
          Supabase PostgreSQL 17, Firebase Authentication, Three.js, and Ed25519 JWS licensing.
          The frontend is hosted on Vercel; the Express API is being wired into Vercel Functions.
        </p>
      </div>

      <div className="mt-8 grid gap-6 md:grid-cols-2">
        <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-6">
          <h2 className="font-display text-lg font-semibold text-white">
            Architecture Trade-offs & Runtime Alignment
          </h2>
          <ul className="mt-4 space-y-3 text-sm leading-relaxed text-slate-300">
            <li>
              <strong className="text-white">Supabase PostgreSQL 17 + Firebase Auth:</strong>{' '}
              Drizzle ORM connects through a dedicated NOBYPASSRLS application role with verified
              CA TLS. Firebase ID tokens are verified server-side; production migrations remain
              gated until disposable-database rehearsal and security acceptance are complete.
            </li>
            <li>
              <strong className="text-white">Vercel frontend + Express API:</strong> The Vite SPA
              remains the frontend build. API routes are exposed through a Node.js function that
              reuses the existing Express router; API liveness is separate from database readiness.
            </li>
            <li>
              <strong className="text-white">Direct Three.js Engine:</strong> Mounted in an
              isolated useRef container rather than @react-three/fiber to avoid React 19
              reconciler mismatch and support software-WebGL pacing cleanly.
            </li>
            <li>
              <strong className="text-white">Honest Domain & SSL Telemetry:</strong> DNS TXT checks
              execute live via node:dns/promises. SSL status remains not_provisioned or
              pending_infra until real reverse-proxy TLS termination is attached.
            </li>
          </ul>
        </div>

        <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-6">
          <h2 className="font-display text-lg font-semibold text-white">
            Separation of Concerns
          </h2>
          <ul className="mt-4 space-y-3 text-sm leading-relaxed text-slate-300">
            <li>
              <strong className="text-white">1. Multi-Tenant Platform Subscription:</strong>{' '}
              Governs tenant access to SAMGROVE SaaS workspaces and the 30 configurable modules.
            </li>
            <li>
              <strong className="text-white">2. Central Licensing Authority:</strong> Independent
              cryptographic registry issuing Ed25519 JWS entitlements for Cloud and Self-Hosted
              installations.
            </li>
            <li>
              <strong className="text-white">3. Individual Tenant Business Data:</strong> Logically
              isolated per tenant_id with server-verified memberships; frontend headers are never
              trusted without DB authorization.
            </li>
          </ul>
        </div>
      </div>

      <section className="mt-10">
        <h2 className="font-display text-2xl font-semibold text-white">
          Incremental Delivery Roadmap
        </h2>
        <p className="mt-2 max-w-3xl text-sm leading-relaxed text-slate-400">
          Each phase is delivered and accepted in sequence. A phase is marked implemented only
          after its code, runtime integration, security gates, and verification evidence are complete.
        </p>
        <div className="mt-4 space-y-3">
          {PHASES.map((item) => (
            <div
              key={item.phase}
              className="flex flex-col justify-between gap-3 rounded-xl border border-white/[0.08] bg-[#131824] p-5 sm:flex-row sm:items-center"
            >
              <div>
                <p className="font-display text-base font-semibold text-white">{item.phase}</p>
                <p className="mt-1 text-sm text-slate-300">{item.scope}</p>
              </div>
              <span
                className={[
                  'shrink-0 font-mono text-xs font-semibold',
                  item.status === 'Implemented'
                    ? 'text-emerald-400'
                    : item.status === 'In Progress'
                      ? 'text-amber-300'
                      : 'text-slate-400',
                ].join(' ')}
              >
                {item.status}
              </span>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
};
