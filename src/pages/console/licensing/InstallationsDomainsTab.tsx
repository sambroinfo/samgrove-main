import React from 'react';
import type { InstallationItem, LicenseDomainItem, TransferItem } from './types';

interface Props {
  idToken: string | null;
  installations: InstallationItem[];
  domains: LicenseDomainItem[];
  transfers: TransferItem[];
  onRefresh: () => Promise<void>;
  onError: (msg: string | null) => void;
}

export const InstallationsDomainsTab: React.FC<Props> = ({
  idToken,
  installations,
  domains,
  transfers,
  onRefresh,
  onError,
}) => {
  const handleInstallStatus = async (installId: number, status: 'active' | 'revoked') => {
    if (!idToken) return;
    onError(null);
    const res = await fetch(`/api/licensing/admin/installations/${installId}/status`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${idToken}`,
      },
      body: JSON.stringify({
        status,
        reason: status === 'revoked' ? 'Revoked from Central Console' : 'Reinstated from Central Console',
      }),
    });
    if (!res.ok) {
      const data = await res.json();
      onError(data.error || 'Failed to update installation.');
      return;
    }
    await onRefresh();
  };

  const handleVerifyDns = async (domainId: number) => {
    if (!idToken) return;
    onError(null);
    const res = await fetch(`/api/licensing/admin/domains/${domainId}/verify-dns`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${idToken}` },
    });
    const data = await res.json();
    if (!res.ok) {
      onError(data.error || 'DNS TXT verification failed.');
      return;
    }
    if (!data.verified && data.lookupNote) {
      onError(data.lookupNote);
    }
    await onRefresh();
  };

  const handleDomainDecision = async (
    domainId: number,
    decision: 'approved' | 'rejected' | 'removed'
  ) => {
    if (!idToken) return;
    onError(null);
    const res = await fetch(`/api/licensing/admin/domains/${domainId}/decision`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${idToken}`,
      },
      body: JSON.stringify({ decision }),
    });
    const data = await res.json();
    if (!res.ok) {
      onError(data.error || 'Domain decision rejected.');
      return;
    }
    await onRefresh();
  };

  const handleTransferDecision = async (id: number, decision: 'approved' | 'rejected') => {
    if (!idToken) return;
    onError(null);
    const res = await fetch(`/api/licensing/admin/transfers/${id}/review`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${idToken}`,
      },
      body: JSON.stringify({ decision }),
    });
    const data = await res.json();
    if (!res.ok) {
      onError(data.error || 'Transfer decision failed.');
      return;
    }
    await onRefresh();
  };

  return (
    <div className="space-y-6">
      {/* Installations */}
      <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-6">
        <h2 className="font-display text-lg font-semibold text-white">
          Registered Installations ({installations.length})
        </h2>
        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-white/10 text-slate-400">
                <th className="py-2 pr-4">Installation UUID</th>
                <th className="py-2 pr-4">Type</th>
                <th className="py-2 pr-4">Domain</th>
                <th className="py-2 pr-4">Branch / Ver</th>
                <th className="py-2 pr-4">Status / Health</th>
                <th className="py-2 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {installations.map((inst) => (
                <tr key={inst.id}>
                  <td className="py-2.5 pr-4 font-mono text-[11px] text-white">
                    {inst.installationUuid}
                  </td>
                  <td className="py-2.5 pr-4 text-slate-300">{inst.installationType}</td>
                  <td className="py-2.5 pr-4 font-mono text-slate-200">{inst.domain}</td>
                  <td className="py-2.5 pr-4 font-mono text-slate-300">
                    {inst.branchCode} · v{inst.appVersion}
                  </td>
                  <td className="py-2.5 pr-4">
                    <span
                      className={
                        inst.status === 'active' ? 'text-emerald-400' : 'text-red-400'
                      }
                    >
                      {inst.status}
                    </span>
                    {inst.validationHealth && (
                      <span className="ml-2 font-mono text-[11px] text-slate-400">
                        ({inst.validationHealth.health})
                      </span>
                    )}
                  </td>
                  <td className="py-2.5 text-right">
                    {inst.status === 'active' ? (
                      <button
                        type="button"
                        onClick={() => void handleInstallStatus(inst.id, 'revoked')}
                        className="rounded border border-red-500/40 px-2.5 py-1 text-[11px] text-red-300 hover:bg-red-500/10"
                      >
                        Revoke
                      </button>
                    ) : (
                      <button
                        type="button"
                        onClick={() => void handleInstallStatus(inst.id, 'active')}
                        className="rounded border border-emerald-500/40 px-2.5 py-1 text-[11px] text-emerald-300 hover:bg-emerald-500/10"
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
      </div>

      {/* DNS TXT Domains */}
      <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-6">
        <h2 className="font-display text-lg font-semibold text-white">
          Domain Ownership (DNS TXT) & Approvals
        </h2>
        <div className="mt-4 space-y-3">
          {domains.map((dom) => (
            <div
              key={dom.id}
              className="flex flex-col justify-between gap-3 rounded-lg border border-white/[0.06] bg-[#090B10] p-4 sm:flex-row sm:items-center"
            >
              <div>
                <p className="font-mono text-xs font-semibold text-white">
                  {dom.domain}{' '}
                  <span className="font-normal text-slate-400">({dom.deploymentType})</span>
                </p>
                <p className="mt-1 font-mono text-[11px] text-slate-400">
                  TXT: {dom.txtRecordName} → {dom.verificationToken}
                </p>
                <p className="mt-1 text-[11px] text-slate-300">
                  DNS: <span className="font-mono">{dom.verificationStatus}</span> · Approval:{' '}
                  <span className="font-mono">{dom.approvalStatus}</span>
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => void handleVerifyDns(dom.id)}
                  className="rounded border border-blue-500/40 px-2.5 py-1 text-xs text-blue-300 hover:bg-blue-500/10"
                >
                  Verify DNS TXT
                </button>
                {dom.approvalStatus !== 'approved' && (
                  <button
                    type="button"
                    onClick={() => void handleDomainDecision(dom.id, 'approved')}
                    className="rounded bg-emerald-600 px-2.5 py-1 text-xs font-semibold text-white hover:bg-emerald-500"
                  >
                    Approve
                  </button>
                )}
                {dom.approvalStatus !== 'rejected' && (
                  <button
                    type="button"
                    onClick={() => void handleDomainDecision(dom.id, 'rejected')}
                    className="rounded border border-amber-500/40 px-2.5 py-1 text-xs text-amber-300 hover:bg-amber-500/10"
                  >
                    Reject
                  </button>
                )}
                {dom.approvalStatus !== 'removed' && (
                  <button
                    type="button"
                    onClick={() => void handleDomainDecision(dom.id, 'removed')}
                    className="rounded border border-red-500/40 px-2.5 py-1 text-xs text-red-300 hover:bg-red-500/10"
                  >
                    Remove
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Pending Transfers */}
      <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-6">
        <h2 className="font-display text-lg font-semibold text-white">
          Domain, Installation & Ownership Transfer Queue
        </h2>
        <div className="mt-4 space-y-3">
          {transfers.map((tr) => (
            <div
              key={tr.id}
              className="flex flex-col justify-between gap-3 rounded-lg border border-white/[0.06] bg-[#090B10] p-4 sm:flex-row sm:items-center"
            >
              <div>
                <p className="text-xs font-semibold text-white">
                  {tr.requestType} · {tr.currentValue} → {tr.requestedValue}
                </p>
                <p className="mt-1 text-xs text-slate-400">
                  Requested by {tr.requestedByEmail} — {tr.reason}
                </p>
              </div>
              <div className="flex items-center gap-2">
                {tr.status === 'pending' ? (
                  <>
                    <button
                      type="button"
                      onClick={() => void handleTransferDecision(tr.id, 'approved')}
                      className="rounded bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500"
                    >
                      Approve
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleTransferDecision(tr.id, 'rejected')}
                      className="rounded border border-red-500/40 px-3 py-1.5 text-xs font-semibold text-red-300 hover:bg-red-500/10"
                    >
                      Reject
                    </button>
                  </>
                ) : (
                  <span className="font-mono text-xs text-slate-400">{tr.status}</span>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
