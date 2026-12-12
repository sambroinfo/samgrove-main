import React from 'react';
import type {
  HistoryEventItem,
  InstallationItem,
  LicensingOverviewData,
  ValidationLogItem,
} from './types';

interface Props {
  summaryReport: LicensingOverviewData['summaryReport'];
  installations: InstallationItem[];
  historyEvents: HistoryEventItem[];
  logs: ValidationLogItem[];
}

export const HealthAuditReportsTab: React.FC<Props> = ({
  summaryReport,
  installations,
  historyEvents,
  logs,
}) => {
  return (
    <div className="space-y-6">
      {/* Executive Licensing Reports */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-4">
          <p className="text-[11px] uppercase tracking-wider text-slate-400">Active Licenses</p>
          <p className="mt-1 font-mono text-2xl font-bold text-emerald-400">
            {summaryReport.activeLicenses}
            <span className="text-xs font-normal text-slate-400"> / {summaryReport.totalLicenses}</span>
          </p>
        </div>
        <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-4">
          <p className="text-[11px] uppercase tracking-wider text-slate-400">
            Installations (Cloud / Self-Hosted)
          </p>
          <p className="mt-1 font-mono text-2xl font-bold text-white">
            {summaryReport.cloudInstallations} / {summaryReport.selfHostedInstallations}
          </p>
        </div>
        <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-4">
          <p className="text-[11px] uppercase tracking-wider text-slate-400">
            Offline Warning / Expired
          </p>
          <p className="mt-1 font-mono text-2xl font-bold text-amber-300">
            {summaryReport.offlineWarningInstalls} / {summaryReport.offlineExpiredInstalls}
          </p>
        </div>
        <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-4">
          <p className="text-[11px] uppercase tracking-wider text-slate-400">
            Pending Approvals (Dom/Tx/Rel)
          </p>
          <p className="mt-1 font-mono text-2xl font-bold text-blue-300">
            {summaryReport.pendingDomainApprovals} / {summaryReport.pendingTransfers} /{' '}
            {summaryReport.pendingReleases}
          </p>
        </div>
      </div>

      {/* Validation Health & Offline Monitor */}
      <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-6">
        <h2 className="font-display text-lg font-semibold text-white">
          Validation Health & Offline Grace Monitor (Max 30d Cap)
        </h2>
        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-white/10 text-slate-400">
                <th className="py-2 pr-4">Domain</th>
                <th className="py-2 pr-4">UUID</th>
                <th className="py-2 pr-4">Last Validated</th>
                <th className="py-2 pr-4">Grace Remaining</th>
                <th className="py-2">Health State</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {installations.map((inst) => (
                <tr key={inst.id}>
                  <td className="py-2.5 pr-4 font-mono text-white">{inst.domain}</td>
                  <td className="py-2.5 pr-4 font-mono text-[11px] text-slate-400">
                    {inst.installationUuid}
                  </td>
                  <td className="py-2.5 pr-4 font-mono text-slate-300">
                    {new Date(inst.lastValidatedAt).toLocaleString()}
                  </td>
                  <td className="py-2.5 pr-4 font-mono text-slate-200">
                    {inst.validationHealth?.remainingGraceHours ?? 0}h /{' '}
                    {(inst.validationHealth?.effectiveGraceDays ?? 30) * 24}h
                  </td>
                  <td className="py-2.5 font-mono">
                    <span
                      className={
                        inst.validationHealth?.health === 'healthy'
                          ? 'text-emerald-400'
                          : inst.validationHealth?.health === 'grace_warning'
                            ? 'text-amber-300'
                            : 'text-red-400'
                      }
                    >
                      {inst.validationHealth?.health ?? 'unknown'}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Audit History & Heartbeat Logs */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-6">
          <h3 className="font-display text-base font-semibold text-white">
            Immutable License History Events
          </h3>
          <div className="mt-3 max-h-72 overflow-auto space-y-2">
            {historyEvents.map((ev) => (
              <div
                key={ev.id}
                className="rounded-lg border border-white/[0.06] bg-[#090B10] p-3 text-xs"
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono font-semibold text-blue-300">{ev.eventType}</span>
                  <span className="font-mono text-[10px] text-slate-500">
                    {new Date(ev.createdAt).toLocaleString()}
                  </span>
                </div>
                <p className="mt-1 text-slate-300">{ev.reason ?? 'Recorded state transition'}</p>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-6">
          <h3 className="font-display text-base font-semibold text-white">
            Heartbeat & Validation Audit Logs
          </h3>
          <div className="mt-3 max-h-72 overflow-auto space-y-2">
            {logs.map((log) => (
              <div
                key={log.id}
                className="rounded-lg border border-white/[0.06] bg-[#090B10] p-3 text-xs"
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono text-white">
                    {log.eventType} ·{' '}
                    <span
                      className={
                        log.outcome === 'allowed' ? 'text-emerald-400' : 'text-red-400'
                      }
                    >
                      {log.outcome}
                    </span>
                  </span>
                  <span className="font-mono text-[10px] text-slate-500">
                    {new Date(log.createdAt).toLocaleString()}
                  </span>
                </div>
                <p className="mt-1 font-mono text-[10px] text-slate-400">
                  UUID: {log.installationUuid}
                </p>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
