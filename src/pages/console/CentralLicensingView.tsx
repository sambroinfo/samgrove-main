import React, { useCallback, useEffect, useState } from 'react';
import { useAuth } from '../../context/AuthContext';
import { canAccessLicensingAuthority } from '../../domain/tenantContext';
import { CompaniesProductsTab } from './licensing/CompaniesProductsTab';
import { EntitlementsReleasesTab } from './licensing/EntitlementsReleasesTab';
import { HealthAuditReportsTab } from './licensing/HealthAuditReportsTab';
import { InstallationsDomainsTab } from './licensing/InstallationsDomainsTab';
import { OverviewAndLicensesTab } from './licensing/OverviewAndLicensesTab';
import type { LicensingOverviewData } from './licensing/types';

type TabId = 'licenses' | 'companies' | 'installs' | 'entitlements' | 'reports';

export const CentralLicensingView: React.FC = () => {
  const { idToken, actor } = useAuth();
  const [activeTab, setActiveTab] = useState<TabId>('licenses');
  const [overview, setOverview] = useState<LicensingOverviewData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [authorityStatus, setAuthorityStatus] = useState<{
    activeKeyId: string;
    signingAvailable: boolean;
    verificationConfigured: boolean;
    signingReason: string;
  } | null>(null);

  const authorized = canAccessLicensingAuthority(actor, 'licensing:read');

  const loadData = useCallback(async () => {
    if (!idToken) return;
    try {
      const [res, keyRes] = await Promise.all([
        fetch('/api/licensing/admin/overview', {
          headers: { Authorization: `Bearer ${idToken}` },
        }),
        fetch('/api/licensing/public-key'),
      ]);
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to load licensing console.');
      if (keyRes.ok) {
        const keyData = await keyRes.json();
        setAuthorityStatus({
          activeKeyId: keyData.activeKeyId,
          signingAvailable: Boolean(keyData.signingAvailable),
          verificationConfigured: Boolean(keyData.verificationConfigured),
          signingReason: keyData.signingReason ?? '',
        });
      }
      setOverview(data);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load licensing data.');
    }
  }, [idToken]);

  useEffect(() => {
    if (authorized) {
      void loadData();
    }
  }, [authorized, loadData]);

  if (!authorized) {
    return (
      <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-6 text-sm text-amber-200">
        SAMGROVE Central Licensing Authority access requires Platform Owner or Licensing Officer privileges.
      </div>
    );
  }

  const tabs: Array<{ id: TabId; label: string }> = [
    { id: 'licenses', label: 'Licenses & Issuance' },
    { id: 'companies', label: 'Companies, Products & Branches' },
    { id: 'installs', label: 'Installations, DNS & Transfers' },
    { id: 'entitlements', label: 'Modules, Add-ons & Releases' },
    { id: 'reports', label: 'Health & Audit Reports' },
  ];

  return (
    <div className="space-y-6">
      {authorityStatus && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-white/[0.08] bg-[#131824] px-5 py-3.5 text-xs">
          <div>
            <span className="text-slate-400">Active Signing Key ID: </span>
            <span className="font-mono font-semibold text-white">
              {authorityStatus.activeKeyId}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-4">
            <span
              className={
                authorityStatus.verificationConfigured ? 'text-emerald-400' : 'text-amber-300'
              }
            >
              Public Key:{' '}
              {authorityStatus.verificationConfigured ? 'Configured' : 'Awaiting Key'}
            </span>
            <span
              className={
                authorityStatus.signingAvailable ? 'text-emerald-400' : 'text-amber-300'
              }
            >
              Private Secret:{' '}
              {authorityStatus.signingAvailable
                ? 'Active'
                : 'Unavailable (Signing Disabled — No Simulation)'}
            </span>
          </div>
        </div>
      )}

      <div className="flex flex-wrap gap-2 border-b border-white/[0.08] pb-3">
        {tabs.map((tab) => (
          <button
            key={tab.id}
            type="button"
            onClick={() => setActiveTab(tab.id)}
            className={`rounded-lg px-3.5 py-2 text-xs font-semibold transition-colors ${
              activeTab === tab.id
                ? 'bg-blue-600 text-white'
                : 'border border-white/10 bg-[#131824] text-slate-300 hover:text-white'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {error && (
        <div className="rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-2.5 text-xs text-red-200">
          {error}
        </div>
      )}

      {!overview ? (
        <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-6 text-xs text-slate-400">
          Loading Central Licensing Authority registry...
        </div>
      ) : (
        <>
          {activeTab === 'licenses' && (
            <OverviewAndLicensesTab
              idToken={idToken}
              products={overview.products}
              plans={overview.plans}
              companies={overview.companies}
              licenses={overview.licenses}
              branches={overview.branches}
              entitlements={overview.entitlements}
              historyEvents={overview.historyEvents}
              onRefresh={loadData}
              onError={setError}
            />
          )}
          {activeTab === 'companies' && (
            <CompaniesProductsTab
              idToken={idToken}
              companies={overview.companies}
              products={overview.products}
              licenses={overview.licenses}
              branches={overview.branches}
              onRefresh={loadData}
              onError={setError}
            />
          )}
          {activeTab === 'installs' && (
            <InstallationsDomainsTab
              idToken={idToken}
              installations={overview.installations}
              domains={overview.domains}
              transfers={overview.transfers}
              onRefresh={loadData}
              onError={setError}
            />
          )}
          {activeTab === 'entitlements' && (
            <EntitlementsReleasesTab
              idToken={idToken}
              licenses={overview.licenses}
              products={overview.products}
              moduleCatalog={overview.moduleCatalog}
              entitlements={overview.entitlements}
              releases={overview.releases}
              updateLogs={overview.updateLogs}
              onRefresh={loadData}
              onError={setError}
            />
          )}
          {activeTab === 'reports' && (
            <HealthAuditReportsTab
              summaryReport={overview.summaryReport}
              installations={overview.installations}
              historyEvents={overview.historyEvents}
              logs={overview.logs}
            />
          )}
        </>
      )}
    </div>
  );
};
