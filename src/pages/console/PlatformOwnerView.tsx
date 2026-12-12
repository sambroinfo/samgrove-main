import React, { useCallback, useEffect, useState } from 'react';
import { useAuth } from '../../context/AuthContext';

interface TenantRow {
  id: string;
  slug: string;
  name: string;
  tenantType: string;
  status: string;
  countryCode: string;
  currency: string;
  isolationMode: string;
  contactEmail: string | null;
}

interface DomainRow {
  id: number;
  tenantId: string;
  hostname: string;
  experienceType: string;
  verificationToken: string;
  verificationStatus: string;
  sslStatus: string;
}

interface AuditRow {
  id: number;
  actorEmail: string | null;
  action: string;
  resourceType: string;
  resourceId: string | null;
  createdAt: string;
}

export const PlatformOwnerView: React.FC = () => {
  const { idToken, actor } = useAuth();
  const [tenants, setTenants] = useState<TenantRow[]>([]);
  const [domains, setDomains] = useState<DomainRow[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [dnsMessage, setDnsMessage] = useState<string | null>(null);

  // Provision form
  const [name, setName] = useState('');
  const [slug, setSlug] = useState('');
  const [contactEmail, setContactEmail] = useState('');
  const [countryCode, setCountryCode] = useState('BD');
  const [currency, setCurrency] = useState<'BDT' | 'USD'>('BDT');
  const [creating, setCreating] = useState(false);

  const loadData = useCallback(async () => {
    if (!idToken) return;
    setLoading(true);
    try {
      const res = await fetch('/api/platform/overview', {
        headers: { Authorization: `Bearer ${idToken}` },
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to load platform overview.');
      setTenants(data.tenants ?? []);
      setDomains(data.domains ?? []);
      setAuditLogs(data.auditLogs ?? []);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch platform data.');
    } finally {
      setLoading(false);
    }
  }, [idToken]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handleProvisionTenant = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!idToken) return;
    setCreating(true);
    try {
      const res = await fetch('/api/platform/tenants', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${idToken}`,
        },
        body: JSON.stringify({
          name,
          slug,
          contactEmail,
          countryCode,
          currency,
          defaultLocale: countryCode === 'BD' ? 'bn' : 'en',
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Tenant creation failed.');
      setName('');
      setSlug('');
      setContactEmail('');
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not provision tenant.');
    } finally {
      setCreating(false);
    }
  };

  const handleToggleStatus = async (tenant: TenantRow) => {
    if (!idToken) return;
    const nextStatus = tenant.status === 'active' ? 'suspended' : 'active';
    const res = await fetch(`/api/platform/tenants/${tenant.id}/status`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${idToken}`,
      },
      body: JSON.stringify({ status: nextStatus }),
    });
    if (res.ok) {
      await loadData();
    } else {
      const body = await res.json().catch(() => ({}));
      setError(body.error || 'Failed to update status.');
    }
  };

  const handleDnsCheck = async (domainId: number) => {
    if (!idToken) return;
    setDnsMessage(null);
    const res = await fetch(`/api/platform/domains/${domainId}/verify-check`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${idToken}` },
    });
    const data = await res.json();
    if (res.ok) {
      setDnsMessage(`${data.domain.hostname}: ${data.lookupNote}`);
      await loadData();
    } else {
      setDnsMessage(data.error || 'DNS check failed.');
    }
  };

  if (!actor?.isPlatformOwner) {
    return (
      <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-6 text-sm text-amber-200">
        Platform Owner privileges are required to administer global tenants and infrastructure.
      </div>
    );
  }

  return (
    <div className="space-y-8">
      <div className="grid gap-4 sm:grid-cols-4">
        <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-4">
          <p className="text-xs text-slate-400">Total Tenants</p>
          <p className="mt-1 font-mono text-2xl font-semibold text-white tabular-nums">
            {tenants.length}
          </p>
        </div>
        <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-4">
          <p className="text-xs text-slate-400">External Companies</p>
          <p className="mt-1 font-mono text-2xl font-semibold text-white tabular-nums">
            {tenants.filter((t) => t.tenantType === 'external').length}
          </p>
        </div>
        <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-4">
          <p className="text-xs text-slate-400">Configured Domains</p>
          <p className="mt-1 font-mono text-2xl font-semibold text-white tabular-nums">
            {domains.length}
          </p>
        </div>
        <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-4">
          <p className="text-xs text-slate-400">Recent Audit Events</p>
          <p className="mt-1 font-mono text-2xl font-semibold text-white tabular-nums">
            {auditLogs.length}
          </p>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-xs text-red-200">
          {error}
        </div>
      )}

      {/* Provision External Tenant */}
      <form
        onSubmit={handleProvisionTenant}
        className="rounded-xl border border-white/[0.08] bg-[#131824] p-6"
      >
        <h2 className="font-display text-lg font-semibold text-white">
          Provision External Company Tenant
        </h2>
        <div className="mt-4 grid gap-4 sm:grid-cols-5">
          <input
            type="text"
            required
            placeholder="Company Name"
            aria-label="Company Name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-xs text-white"
          />
          <input
            type="text"
            required
            pattern="^[a-z0-9-]+$"
            placeholder="tenant-slug"
            aria-label="Tenant Slug"
            value={slug}
            onChange={(e) => setSlug(e.target.value.toLowerCase())}
            className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 font-mono text-xs text-white"
          />
          <input
            type="email"
            required
            placeholder="admin@company.com"
            aria-label="Admin Email"
            value={contactEmail}
            onChange={(e) => setContactEmail(e.target.value)}
            className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-xs text-white"
          />
          <div className="flex gap-2">
            <select
              aria-label="Country Code"
              value={countryCode}
              onChange={(e) => setCountryCode(e.target.value)}
              className="w-full rounded-lg border border-white/10 bg-[#090B10] px-2 py-2 text-xs text-white"
            >
              <option value="BD">BD</option>
              <option value="SG">SG</option>
              <option value="AE">AE</option>
              <option value="US">US</option>
            </select>
            <select
              aria-label="Currency"
              value={currency}
              onChange={(e) => setCurrency(e.target.value as 'BDT' | 'USD')}
              className="w-full rounded-lg border border-white/10 bg-[#090B10] px-2 py-2 text-xs text-white"
            >
              <option value="BDT">BDT</option>
              <option value="USD">USD</option>
            </select>
          </div>
          <button
            type="submit"
            disabled={creating}
            className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-50"
          >
            {creating ? 'Provisioning...' : 'Provision Tenant'}
          </button>
        </div>
      </form>

      {/* Tenant Registry Table */}
      <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-6">
        <h2 className="font-display text-lg font-semibold text-white">Tenant Registry</h2>
        {loading ? (
          <p className="mt-4 text-xs text-slate-400">Loading tenants...</p>
        ) : (
          <div className="mt-4 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-white/10 text-slate-400">
                  <th className="py-2.5 pr-4 font-medium">Organization</th>
                  <th className="py-2.5 pr-4 font-medium">Slug</th>
                  <th className="py-2.5 pr-4 font-medium">Type</th>
                  <th className="py-2.5 pr-4 font-medium">Market</th>
                  <th className="py-2.5 pr-4 font-medium">Isolation</th>
                  <th className="py-2.5 pr-4 font-medium">Status</th>
                  <th className="py-2.5 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06]">
                {tenants.map((t) => (
                  <tr key={t.id} className="hover:bg-white/[0.02]">
                    <td className="py-3 pr-4 font-medium text-white">{t.name}</td>
                    <td className="py-3 pr-4 font-mono text-slate-300">{t.slug}</td>
                    <td className="py-3 pr-4 text-slate-300">{t.tenantType}</td>
                    <td className="py-3 pr-4 font-mono text-slate-300">
                      {t.countryCode} / {t.currency}
                    </td>
                    <td className="py-3 pr-4 font-mono text-slate-400">{t.isolationMode}</td>
                    <td className="py-3 pr-4">
                      <span
                        className={
                          t.status === 'active' ? 'text-emerald-400' : 'text-amber-400'
                        }
                      >
                        {t.status}
                      </span>
                    </td>
                    <td className="py-3 text-right">
                      {t.tenantType === 'external' ? (
                        <button
                          type="button"
                          onClick={() => void handleToggleStatus(t)}
                          className="rounded border border-white/15 px-2.5 py-1 text-xs text-slate-200 hover:bg-white/5"
                        >
                          {t.status === 'active' ? 'Suspend' : 'Reactivate'}
                        </button>
                      ) : (
                        <span className="text-slate-500">Protected Primary</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Domain & SSL Verification Table (Honest Infrastructure Status) */}
      <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="font-display text-lg font-semibold text-white">
            Configurable Domains & DNS Verification
          </h2>
          <span className="text-xs text-slate-400">
            Live DNS TXT checks; SSL remains pending until edge proxy is configured
          </span>
        </div>

        {dnsMessage && (
          <div className="mt-3 rounded-lg border border-blue-500/30 bg-blue-500/10 px-3 py-2 text-xs text-blue-200">
            {dnsMessage}
          </div>
        )}

        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-white/10 text-slate-400">
                <th className="py-2.5 pr-4 font-medium">Hostname</th>
                <th className="py-2.5 pr-4 font-medium">Experience</th>
                <th className="py-2.5 pr-4 font-medium">TXT Token</th>
                <th className="py-2.5 pr-4 font-medium">DNS Status</th>
                <th className="py-2.5 pr-4 font-medium">SSL Status</th>
                <th className="py-2.5 text-right font-medium">Check</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {domains.map((d) => (
                <tr key={d.id}>
                  <td className="py-2.5 pr-4 font-mono text-white">{d.hostname}</td>
                  <td className="py-2.5 pr-4 text-slate-300">{d.experienceType}</td>
                  <td className="py-2.5 pr-4 font-mono text-slate-400">{d.verificationToken}</td>
                  <td className="py-2.5 pr-4 text-slate-300">{d.verificationStatus}</td>
                  <td className="py-2.5 pr-4 text-slate-400">{d.sslStatus}</td>
                  <td className="py-2.5 text-right">
                    <button
                      type="button"
                      onClick={() => void handleDnsCheck(d.id)}
                      className="rounded border border-white/15 px-2.5 py-1 text-xs text-slate-200 hover:bg-white/5"
                    >
                      Verify DNS
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
