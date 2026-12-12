import React, { useState } from 'react';
import type {
  EntitlementItem,
  LicenseItem,
  ModuleCatalogItem,
  ProductItem,
  ReleaseItem,
  UpdateLogItem,
} from './types';

interface Props {
  idToken: string | null;
  licenses: LicenseItem[];
  products: ProductItem[];
  moduleCatalog: ModuleCatalogItem[];
  entitlements: EntitlementItem[];
  releases: ReleaseItem[];
  updateLogs: UpdateLogItem[];
  onRefresh: () => Promise<void>;
  onError: (msg: string | null) => void;
}

export const EntitlementsReleasesTab: React.FC<Props> = ({
  idToken,
  licenses,
  products,
  moduleCatalog,
  entitlements,
  releases,
  updateLogs,
  onRefresh,
  onError,
}) => {
  const [selectedLicenseId, setSelectedLicenseId] = useState(licenses[0]?.id ?? '');
  const [itemKey, setItemKey] = useState('ai_copilot_addon');
  const [itemKind, setItemKind] = useState<'module' | 'addon'>('addon');
  const [updateMonths, setUpdateMonths] = useState(12);
  const [supportMonths, setSupportMonths] = useState(12);

  const [relProductId, setRelProductId] = useState(products[0]?.id ?? 0);
  const [relVersion, setRelVersion] = useState('');
  const [relChecksum, setRelChecksum] = useState('');
  const [relMinVersion, setRelMinVersion] = useState('1.0.0');
  const [relNotes, setRelNotes] = useState('');

  const effectiveLicenseId = selectedLicenseId || licenses[0]?.id || '';
  const selectedLicense = licenses.find((l) => l.id === effectiveLicenseId);
  const productCatalog = moduleCatalog.filter(
    (m) => !selectedLicense || m.productId === selectedLicense.productId
  );

  const handleGrantEntitlement = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!idToken || !effectiveLicenseId) return;
    onError(null);
    const res = await fetch(`/api/licensing/admin/licenses/${effectiveLicenseId}/entitlements`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${idToken}`,
      },
      body: JSON.stringify({
        itemKey,
        itemKind,
        updateMonths,
        supportMonths,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      onError(data.error || 'Failed to grant entitlement.');
      return;
    }
    await onRefresh();
  };

  const handlePublishRelease = async (e: React.FormEvent) => {
    e.preventDefault();
    const pid = relProductId || products[0]?.id;
    if (!idToken || !pid) return;
    onError(null);
    const res = await fetch('/api/licensing/admin/releases', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${idToken}`,
      },
      body: JSON.stringify({
        productId: pid,
        version: relVersion,
        channel: 'stable',
        checksumSha256: relChecksum,
        minCompatibleVersion: relMinVersion,
        releaseNotes: relNotes,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      onError(data.error || 'Failed to publish release.');
      return;
    }
    setRelVersion('');
    setRelChecksum('');
    setRelNotes('');
    await onRefresh();
  };

  const handleReleaseApproval = async (
    releaseId: number,
    approvalStatus: 'approved' | 'yanked'
  ) => {
    if (!idToken) return;
    onError(null);
    const res = await fetch(`/api/licensing/admin/releases/${releaseId}/approve`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${idToken}`,
      },
      body: JSON.stringify({ approvalStatus }),
    });
    if (!res.ok) {
      const data = await res.json();
      onError(data.error || 'Release approval update failed.');
      return;
    }
    await onRefresh();
  };

  return (
    <div className="space-y-6">
      {/* Module & Add-on Independent Entitlements */}
      <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-6">
        <h2 className="font-display text-lg font-semibold text-white">
          Module & Add-on Entitlements (Independent Update & Support Periods)
        </h2>
        <p className="mt-1 text-xs text-slate-400">
          Purchasing or extending a new module or add-on tracks independent dates and never resets earlier entitlement periods.
        </p>

        <form onSubmit={handleGrantEntitlement} className="mt-4 grid gap-3 sm:grid-cols-6">
          <select
            value={effectiveLicenseId}
            onChange={(e) => setSelectedLicenseId(e.target.value)}
            className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-xs text-white sm:col-span-2"
          >
            {licenses.map((l) => (
              <option key={l.id} value={l.id}>
                {l.companyName} · {l.licenseKeyMasked ?? l.licenseKey}
              </option>
            ))}
          </select>
          <select
            value={itemKey}
            onChange={(e) => {
              const key = e.target.value;
              setItemKey(key);
              const cat = productCatalog.find((c) => c.moduleKey === key);
              if (cat) setItemKind(cat.kind === 'addon' ? 'addon' : 'module');
            }}
            className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-xs text-white"
          >
            {productCatalog.map((m) => (
              <option key={m.id} value={m.moduleKey}>
                {m.name} ({m.kind})
              </option>
            ))}
          </select>
          <select
            value={itemKind}
            onChange={(e) => setItemKind(e.target.value as 'module' | 'addon')}
            className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-xs text-white"
          >
            <option value="module">Module</option>
            <option value="addon">Add-on</option>
          </select>
          <input
            type="number"
            min={0}
            max={120}
            value={updateMonths}
            aria-label="Update Months"
            onChange={(e) => {
              const v = Number(e.target.value);
              setUpdateMonths(v);
              setSupportMonths(v);
            }}
            className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 font-mono text-xs text-white"
          />
          <button
            type="submit"
            className="rounded-lg bg-violet-600 px-4 py-2 text-xs font-semibold text-white hover:bg-violet-500"
          >
            Grant / Extend
          </button>
        </form>

        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-white/10 text-slate-400">
                <th className="py-2 pr-4">Item Key</th>
                <th className="py-2 pr-4">Kind</th>
                <th className="py-2 pr-4">Purchased</th>
                <th className="py-2 pr-4">Updates Until</th>
                <th className="py-2">Support Until</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {entitlements
                .filter((e) => e.licenseId === effectiveLicenseId)
                .map((e) => (
                  <tr key={e.id}>
                    <td className="py-2 pr-4 font-mono text-white">{e.itemKey}</td>
                    <td className="py-2 pr-4 text-slate-300">{e.itemKind}</td>
                    <td className="py-2 pr-4 font-mono text-slate-400">
                      {new Date(e.purchasedAt).toLocaleDateString()}
                    </td>
                    <td className="py-2 pr-4 font-mono text-emerald-300">
                      {e.updatesUntil ? new Date(e.updatesUntil).toLocaleDateString() : 'None'}
                    </td>
                    <td className="py-2 font-mono text-blue-300">
                      {e.supportUntil ? new Date(e.supportUntil).toLocaleDateString() : 'None'}
                    </td>
                  </tr>
                ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Software Releases */}
      <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-6">
        <h2 className="font-display text-lg font-semibold text-white">
          Software Releases, Checksums & Approval Control
        </h2>
        <form onSubmit={handlePublishRelease} className="mt-4 grid gap-3 sm:grid-cols-5">
          <select
            value={relProductId || products[0]?.id || 0}
            onChange={(e) => setRelProductId(Number(e.target.value))}
            className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-xs text-white"
          >
            {products.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
          <input
            type="text"
            required
            placeholder="Version (e.g. 2.3.0)"
            value={relVersion}
            onChange={(e) => setRelVersion(e.target.value)}
            className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 font-mono text-xs text-white"
          />
          <input
            type="text"
            required
            placeholder="Min Compat (e.g. 2.0.0)"
            value={relMinVersion}
            onChange={(e) => setRelMinVersion(e.target.value)}
            className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 font-mono text-xs text-white"
          />
          <input
            type="text"
            required
            placeholder="64-char SHA-256 checksum"
            value={relChecksum}
            onChange={(e) => setRelChecksum(e.target.value)}
            className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 font-mono text-xs text-white"
          />
          <button
            type="submit"
            className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500"
          >
            Stage Release
          </button>
          <input
            type="text"
            required
            placeholder="Release changelog notes..."
            value={relNotes}
            onChange={(e) => setRelNotes(e.target.value)}
            className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-xs text-white sm:col-span-5"
          />
        </form>

        <div className="mt-4 space-y-2.5">
          {releases.map((rel) => (
            <div
              key={rel.id}
              className="flex flex-col justify-between gap-2 rounded-lg border border-white/[0.06] bg-[#090B10] p-3.5 sm:flex-row sm:items-center"
            >
              <div>
                <p className="font-mono text-xs font-semibold text-white">
                  v{rel.version} ({rel.channel}) · min {rel.minCompatibleVersion} ·{' '}
                  <span
                    className={
                      rel.approvalStatus === 'approved'
                        ? 'text-emerald-400'
                        : rel.approvalStatus === 'pending'
                          ? 'text-amber-300'
                          : 'text-red-400'
                    }
                  >
                    {rel.approvalStatus}
                  </span>
                </p>
                <p className="mt-1 text-xs text-slate-400">{rel.releaseNotes}</p>
                <p className="mt-0.5 font-mono text-[10px] text-slate-500">
                  SHA-256: {rel.checksumSha256}
                </p>
              </div>
              <div className="flex items-center gap-2">
                {rel.approvalStatus !== 'approved' && (
                  <button
                    type="button"
                    onClick={() => void handleReleaseApproval(rel.id, 'approved')}
                    className="rounded bg-emerald-600 px-3 py-1 text-xs font-semibold text-white hover:bg-emerald-500"
                  >
                    Approve Release
                  </button>
                )}
                {rel.approvalStatus !== 'yanked' && (
                  <button
                    type="button"
                    onClick={() => void handleReleaseApproval(rel.id, 'yanked')}
                    className="rounded border border-red-500/40 px-3 py-1 text-xs text-red-300 hover:bg-red-500/10"
                  >
                    Yank
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>

        {updateLogs.length > 0 && (
          <div className="mt-5">
            <h3 className="text-xs font-semibold text-slate-300">Installation Update Check & Install Logs</h3>
            <div className="mt-2 max-h-40 overflow-auto space-y-1">
              {updateLogs.map((u) => (
                <div
                  key={u.id}
                  className="flex items-center justify-between rounded border border-white/[0.05] bg-[#090B10] px-3 py-1.5 font-mono text-[11px]"
                >
                  <span className="text-slate-300">
                    v{u.fromVersion} → v{u.toVersion}
                  </span>
                  <span className={u.outcome === 'allowed' || u.outcome === 'installed' ? 'text-emerald-400' : 'text-amber-300'}>
                    {u.outcome}
                  </span>
                  <span className="text-slate-500">{new Date(u.createdAt).toLocaleString()}</span>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
