import React, { useState } from 'react';
import type {
  BranchItem,
  EntitlementItem,
  HistoryEventItem,
  LicenseItem,
  LicensedCompanyItem,
  PlanItem,
  ProductItem,
} from './types';

interface Props {
  idToken: string | null;
  products: ProductItem[];
  plans: PlanItem[];
  companies: LicensedCompanyItem[];
  licenses: LicenseItem[];
  branches: BranchItem[];
  entitlements: EntitlementItem[];
  historyEvents: HistoryEventItem[];
  onRefresh: () => Promise<void>;
  onError: (msg: string | null) => void;
}

export const OverviewAndLicensesTab: React.FC<Props> = ({
  idToken,
  products,
  plans,
  companies,
  licenses,
  branches,
  entitlements,
  historyEvents,
  onRefresh,
  onError,
}) => {
  const [selectedCompanyId, setSelectedCompanyId] = useState<string>('');
  const [companyName, setCompanyName] = useState('');
  const [companyEmail, setCompanyEmail] = useState('');
  const [productId, setProductId] = useState<number>(() => products[0]?.id ?? 0);
  const [planId, setPlanId] = useState<number>(
    () => plans.find((p) => p.productId === products[0]?.id)?.id ?? 0
  );
  const [licenseType, setLicenseType] = useState<string>('annual');
  const [installSupport, setInstallSupport] = useState<'hybrid' | 'cloud' | 'self_hosted'>('hybrid');
  const [cloudLimit, setCloudLimit] = useState<number>(1);
  const [selfHostedLimit, setSelfHostedLimit] = useState<number>(1);
  const [branchLimit, setBranchLimit] = useState<number>(5);
  const [offlineGraceDays, setOfflineGraceDays] = useState<number>(30);
  const [issuing, setIssuing] = useState(false);
  const [issuedSecretKey, setIssuedSecretKey] = useState<string | null>(null);

  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [selectedLicenseId, setSelectedLicenseId] = useState<string | null>(
    licenses[0]?.id ?? null
  );
  const [actionReason, setActionReason] = useState('Administrative lifecycle action');
  const [mintedToken, setMintedToken] = useState<string | null>(null);

  const effectiveProductId = productId || products[0]?.id || 0;
  const availablePlans = plans.filter((p) => p.productId === effectiveProductId);
  const effectivePlanId =
    availablePlans.some((p) => p.id === planId) ? planId : availablePlans[0]?.id ?? 0;

  const filteredLicenses = licenses.filter((l) =>
    statusFilter === 'all' ? true : l.status === statusFilter
  );
  const selectedLicense = licenses.find((l) => l.id === selectedLicenseId) ?? licenses[0] ?? null;

  const handleSelectCompany = (cid: string) => {
    setSelectedCompanyId(cid);
    const match = companies.find((c) => c.id === cid);
    if (match) {
      setCompanyName(match.name);
      setCompanyEmail(match.primaryEmail);
    }
  };

  const handleIssueLicense = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!idToken || !effectiveProductId || !effectivePlanId) return;
    setIssuing(true);
    setIssuedSecretKey(null);
    onError(null);
    try {
      const res = await fetch('/api/licensing/admin/licenses', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${idToken}`,
        },
        body: JSON.stringify({
          ...(selectedCompanyId ? { companyId: selectedCompanyId } : {}),
          companyName,
          companyEmail,
          productId: effectiveProductId,
          planId: effectivePlanId,
          licenseType,
          installationTypeSupport: installSupport,
          cloudInstallLimit: cloudLimit,
          selfHostedInstallLimit: selfHostedLimit,
          cloudDomainLimit: cloudLimit,
          selfHostedDomainLimit: selfHostedLimit,
          branchLimit,
          offlineGraceDays,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to issue license.');
      setIssuedSecretKey(data.issuedPlaintextKey ?? null);
      setSelectedLicenseId(data.id);
      setCompanyName('');
      setCompanyEmail('');
      setSelectedCompanyId('');
      await onRefresh();
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Issuance error.');
    } finally {
      setIssuing(false);
    }
  };

  const handleStatusChange = async (
    licenseId: string,
    status: 'active' | 'suspended' | 'revoked'
  ) => {
    if (!idToken) return;
    onError(null);
    const res = await fetch(`/api/licensing/admin/licenses/${licenseId}/status`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${idToken}`,
      },
      body: JSON.stringify({ status, reason: actionReason }),
    });
    const data = await res.json();
    if (!res.ok) {
      onError(data.error || 'Unable to update license status.');
      return;
    }
    await onRefresh();
  };

  const handleRenew = async (licenseId: string) => {
    if (!idToken) return;
    onError(null);
    const res = await fetch(`/api/licensing/admin/licenses/${licenseId}/renew`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${idToken}`,
      },
      body: JSON.stringify({
        extendMonths: 12,
        extendUpdateMonths: 12,
        extendSupportMonths: 12,
        reason: actionReason || '12-month renewal via Central Licensing Console',
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      onError(data.error || 'Unable to renew license.');
      return;
    }
    await onRefresh();
  };

  const handleMintToken = async (licenseId: string) => {
    if (!idToken) return;
    onError(null);
    const res = await fetch(`/api/licensing/admin/licenses/${licenseId}/issue-token`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${idToken}` },
    });
    const data = await res.json();
    if (res.ok) {
      setMintedToken(data.token);
    } else {
      onError(data.error || 'Failed to mint JWS token.');
    }
  };

  return (
    <div className="space-y-6">
      {/* Issuance Form */}
      <form
        onSubmit={handleIssueLicense}
        className="rounded-xl border border-white/[0.08] bg-[#131824] p-6"
      >
        <h2 className="font-display text-lg font-semibold text-white">
          Issue Software Company License
        </h2>
        <p className="mt-1 text-xs text-slate-400">
          Generates a cryptographic key stored only as a SHA-256 hash and masked identifier. Plaintext key is displayed once upon creation.
        </p>

        <div className="mt-4 grid gap-3 sm:grid-cols-4">
          <select
            aria-label="Select Registered Company"
            value={selectedCompanyId}
            onChange={(e) => handleSelectCompany(e.target.value)}
            className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-xs text-white"
          >
            <option value="">-- New Independent Company --</option>
            {companies.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name} ({c.companyCode})
              </option>
            ))}
          </select>
          <input
            type="text"
            required
            placeholder="Company Name"
            aria-label="Licensee Company"
            value={companyName}
            onChange={(e) => setCompanyName(e.target.value)}
            className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-xs text-white"
          />
          <input
            type="email"
            required
            placeholder="licensing@company.com"
            aria-label="Licensee Email"
            value={companyEmail}
            onChange={(e) => setCompanyEmail(e.target.value)}
            className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-xs text-white"
          />
          <select
            aria-label="Select Product"
            value={effectiveProductId}
            onChange={(e) => {
              const pid = Number(e.target.value);
              setProductId(pid);
              const first = plans.find((p) => p.productId === pid);
              if (first) {
                setPlanId(first.id);
                setLicenseType(first.licenseType);
              }
            }}
            className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-xs text-white"
          >
            {products.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        </div>

        <div className="mt-3 grid gap-3 sm:grid-cols-6">
          <select
            aria-label="Select License Plan"
            value={effectivePlanId}
            onChange={(e) => {
              const id = Number(e.target.value);
              setPlanId(id);
              const pl = plans.find((x) => x.id === id);
              if (pl) setLicenseType(pl.licenseType);
            }}
            className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-xs text-white sm:col-span-2"
          >
            {availablePlans.map((pl) => (
              <option key={pl.id} value={pl.id}>
                {pl.name}
              </option>
            ))}
          </select>
          <select
            aria-label="License Type"
            value={licenseType}
            onChange={(e) => setLicenseType(e.target.value)}
            className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-xs text-white"
          >
            <option value="trial">Trial</option>
            <option value="subscription">Subscription</option>
            <option value="annual">Annual</option>
            <option value="lifetime">Lifetime</option>
            <option value="custom">Custom</option>
          </select>
          <select
            aria-label="Deployment Support"
            value={installSupport}
            onChange={(e) => setInstallSupport(e.target.value as 'hybrid' | 'cloud' | 'self_hosted')}
            className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-xs text-white"
          >
            <option value="hybrid">Hybrid (Cloud + Self-Hosted)</option>
            <option value="cloud">Cloud SaaS Only</option>
            <option value="self_hosted">Self-Hosted Only</option>
          </select>
          <input
            type="number"
            min={0}
            max={100}
            title="Cloud Install & Domain Limit"
            aria-label="Cloud Limit"
            value={cloudLimit}
            onChange={(e) => setCloudLimit(Number(e.target.value))}
            className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 font-mono text-xs text-white"
          />
          <input
            type="number"
            min={0}
            max={100}
            title="Self-Hosted Install & Domain Limit"
            aria-label="Self-Hosted Limit"
            value={selfHostedLimit}
            onChange={(e) => setSelfHostedLimit(Number(e.target.value))}
            className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 font-mono text-xs text-white"
          />
        </div>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3 text-xs text-slate-300">
            <label className="flex items-center gap-2">
              <span>Branches:</span>
              <input
                type="number"
                min={1}
                max={500}
                value={branchLimit}
                onChange={(e) => setBranchLimit(Number(e.target.value))}
                className="w-20 rounded border border-white/10 bg-[#090B10] px-2 py-1 font-mono text-white"
              />
            </label>
            <label className="flex items-center gap-2">
              <span>Offline Grace (max 30d):</span>
              <input
                type="number"
                min={1}
                max={30}
                value={offlineGraceDays}
                onChange={(e) => setOfflineGraceDays(Number(e.target.value))}
                className="w-20 rounded border border-white/10 bg-[#090B10] px-2 py-1 font-mono text-white"
              />
            </label>
          </div>

          <button
            type="submit"
            disabled={issuing}
            className="rounded-lg bg-violet-600 px-5 py-2 text-xs font-semibold text-white hover:bg-violet-500 disabled:opacity-50"
          >
            {issuing ? 'Issuing License...' : 'Create & Issue License'}
          </button>
        </div>

        {issuedSecretKey && (
          <div className="mt-4 rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-4">
            <p className="text-xs font-semibold text-emerald-300">
              One-Time Plaintext License Key (Copy Now — Never Stored Recoverably in Database)
            </p>
            <p className="mt-1.5 select-all font-mono text-sm font-bold text-white">
              {issuedSecretKey}
            </p>
          </div>
        )}
      </form>

      {/* License Directory */}
      <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="font-display text-lg font-semibold text-white">License Directory</h2>
          <div className="flex items-center gap-2">
            <input
              type="text"
              placeholder="Audit reason for action..."
              value={actionReason}
              onChange={(e) => setActionReason(e.target.value)}
              className="w-56 rounded-lg border border-white/10 bg-[#090B10] px-3 py-1.5 text-xs text-white"
            />
            <select
              aria-label="Filter License Status"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-1.5 text-xs text-white"
            >
              <option value="all">All Statuses</option>
              <option value="active">Active</option>
              <option value="suspended">Suspended</option>
              <option value="revoked">Revoked</option>
              <option value="expired">Expired</option>
            </select>
          </div>
        </div>

        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-white/10 text-slate-400">
                <th className="py-2 pr-4 font-medium">License Key (Masked)</th>
                <th className="py-2 pr-4 font-medium">Company</th>
                <th className="py-2 pr-4 font-medium">Type</th>
                <th className="py-2 pr-4 font-medium">Limits (C/SH/Br)</th>
                <th className="py-2 pr-4 font-medium">Updates / Support</th>
                <th className="py-2 pr-4 font-medium">Status</th>
                <th className="py-2 text-right font-medium">Lifecycle Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {filteredLicenses.map((lic) => (
                <tr
                  key={lic.id}
                  className={selectedLicense?.id === lic.id ? 'bg-white/[0.03]' : undefined}
                >
                  <td className="py-3 pr-4 font-mono text-white">
                    <button
                      type="button"
                      onClick={() => setSelectedLicenseId(lic.id)}
                      className="text-left hover:text-blue-300"
                    >
                      {lic.licenseKeyMasked ?? lic.licenseKey}
                    </button>
                  </td>
                  <td className="py-3 pr-4 text-slate-200">{lic.companyName}</td>
                  <td className="py-3 pr-4 text-slate-300">{lic.licenseType}</td>
                  <td className="py-3 pr-4 font-mono text-slate-300 tabular-nums">
                    {lic.cloudInstallLimit} / {lic.selfHostedInstallLimit} / {lic.branchLimit}
                  </td>
                  <td className="py-3 pr-4 font-mono text-[11px] text-slate-300">
                    {lic.updatesUntil ? new Date(lic.updatesUntil).toLocaleDateString() : 'None'}
                  </td>
                  <td className="py-3 pr-4">
                    <span
                      className={
                        lic.status === 'active'
                          ? 'text-emerald-400'
                          : lic.status === 'suspended'
                            ? 'text-amber-300'
                            : 'text-red-400'
                      }
                    >
                      {lic.status}
                    </span>
                  </td>
                  <td className="py-3 text-right space-x-1.5 whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => void handleMintToken(lic.id)}
                      className="rounded border border-blue-500/40 px-2 py-1 text-[11px] text-blue-300 hover:bg-blue-500/10"
                    >
                      Mint JWS
                    </button>
                    {lic.status !== 'revoked' && (
                      <button
                        type="button"
                        onClick={() => void handleRenew(lic.id)}
                        className="rounded border border-violet-500/40 px-2 py-1 text-[11px] text-violet-300 hover:bg-violet-500/10"
                      >
                        Renew +12m
                      </button>
                    )}
                    {lic.status === 'active' ? (
                      <>
                        <button
                          type="button"
                          onClick={() => void handleStatusChange(lic.id, 'suspended')}
                          className="rounded border border-amber-500/40 px-2 py-1 text-[11px] text-amber-300 hover:bg-amber-500/10"
                        >
                          Suspend
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleStatusChange(lic.id, 'revoked')}
                          className="rounded border border-red-500/40 px-2 py-1 text-[11px] text-red-300 hover:bg-red-500/10"
                        >
                          Revoke
                        </button>
                      </>
                    ) : (
                      <button
                        type="button"
                        onClick={() => void handleStatusChange(lic.id, 'active')}
                        className="rounded border border-emerald-500/40 px-2 py-1 text-[11px] text-emerald-300 hover:bg-emerald-500/10"
                      >
                        Reinstate
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {mintedToken && (
          <div className="mt-4 rounded-lg border border-blue-500/30 bg-[#090B10] p-4">
            <p className="text-xs font-semibold text-blue-300">
              Signed Ed25519 Entitlement JWS Token
            </p>
            <textarea
              readOnly
              rows={3}
              value={mintedToken}
              className="mt-2 w-full rounded border border-white/10 bg-[#131824] p-2 font-mono text-xs text-slate-200"
            />
          </div>
        )}
      </div>

      {/* Selected License Details + Immutable History */}
      {selectedLicense && (
        <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-6">
          <h3 className="font-display text-base font-semibold text-white">
            License Detail · {selectedLicense.companyName} (
            <span className="font-mono">{selectedLicense.licenseKeyMasked ?? selectedLicense.licenseKey}</span>)
          </h3>
          <div className="mt-4 grid gap-4 md:grid-cols-3 text-xs">
            <div className="rounded-lg border border-white/[0.06] bg-[#090B10] p-4">
              <p className="font-semibold text-slate-300">Usage & Coverage</p>
              <p className="mt-2 text-slate-400">
                Software Expiry:{' '}
                <span className="font-mono text-white">
                  {selectedLicense.expiresAt
                    ? new Date(selectedLicense.expiresAt).toLocaleDateString()
                    : 'Perpetual (Lifetime)'}
                </span>
              </p>
              <p className="mt-1 text-slate-400">
                Updates Until:{' '}
                <span className="font-mono text-white">
                  {selectedLicense.updatesUntil
                    ? new Date(selectedLicense.updatesUntil).toLocaleDateString()
                    : 'Expired / None'}
                </span>
              </p>
              <p className="mt-1 text-slate-400">
                Support Until:{' '}
                <span className="font-mono text-white">
                  {selectedLicense.supportUntil
                    ? new Date(selectedLicense.supportUntil).toLocaleDateString()
                    : 'Expired / None'}
                </span>
              </p>
            </div>
            <div className="rounded-lg border border-white/[0.06] bg-[#090B10] p-4">
              <p className="font-semibold text-slate-300">
                Branches ({branches.filter((b) => b.licenseId === selectedLicense.id).length} /{' '}
                {selectedLicense.branchLimit})
              </p>
              <ul className="mt-2 space-y-1 text-slate-400">
                {branches
                  .filter((b) => b.licenseId === selectedLicense.id)
                  .map((b) => (
                    <li key={b.id} className="font-mono text-[11px] text-slate-200">
                      {b.branchCode} — {b.branchName} ({b.status})
                    </li>
                  ))}
              </ul>
            </div>
            <div className="rounded-lg border border-white/[0.06] bg-[#090B10] p-4">
              <p className="font-semibold text-slate-300">
                Active Item Entitlements (
                {entitlements.filter((e) => e.licenseId === selectedLicense.id).length})
              </p>
              <ul className="mt-2 max-h-28 overflow-auto space-y-1 text-[11px] text-slate-300">
                {entitlements
                  .filter((e) => e.licenseId === selectedLicense.id)
                  .map((e) => (
                    <li key={e.id}>
                      <span className="font-mono text-white">{e.itemKey}</span> ({e.itemKind}) · upd:{' '}
                      {e.updatesUntil ? new Date(e.updatesUntil).toLocaleDateString() : 'n/a'}
                    </li>
                  ))}
              </ul>
            </div>
          </div>

          <div className="mt-4">
            <p className="text-xs font-semibold text-slate-300">Immutable License History</p>
            <div className="mt-2 max-h-40 overflow-auto space-y-1.5">
              {historyEvents
                .filter((ev) => ev.licenseId === selectedLicense.id)
                .map((ev) => (
                  <div
                    key={ev.id}
                    className="flex items-center justify-between rounded border border-white/[0.05] bg-[#090B10] px-3 py-1.5 text-[11px]"
                  >
                    <span className="font-mono text-blue-300">{ev.eventType}</span>
                    <span className="text-slate-300">{ev.reason ?? 'Recorded'}</span>
                    <span className="font-mono text-slate-500">
                      {new Date(ev.createdAt).toLocaleString()}
                    </span>
                  </div>
                ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
