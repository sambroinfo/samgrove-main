import React, { useState } from 'react';

interface BrandSlotProps {
  name: string;
  assetUrl?: string | null;
  kind: 'logo' | 'screenshot';
  subtitle?: string;
}

export const BrandSlot: React.FC<BrandSlotProps> = ({ name, assetUrl, kind, subtitle }) => {
  const [loadFailed, setLoadFailed] = useState(false);

  if (assetUrl && !loadFailed) {
    return (
      <div
        className={
          kind === 'logo'
            ? 'inline-flex items-center justify-center rounded-lg border border-white/10 bg-[#0E121B] px-3 py-2'
            : 'overflow-hidden rounded-xl border border-white/10 bg-[#0E121B]'
        }
      >
        <img
          src={assetUrl}
          alt={`${name} official ${kind}`}
          referrerPolicy="no-referrer"
          onError={() => setLoadFailed(true)}
          className={
            kind === 'logo'
              ? 'h-8 w-auto max-w-[140px] object-contain'
              : 'aspect-video w-full object-cover'
          }
        />
      </div>
    );
  }

  const initials = name
    .split(/\s+/)
    .map((w) => w[0])
    .join('')
    .slice(0, 2)
    .toUpperCase();

  if (kind === 'logo') {
    return (
      <div
        className="inline-flex items-center gap-3 rounded-lg border border-dashed border-slate-700 bg-[#0E121B] px-3 py-2"
        title="Official logo asset slot (configurable in SAMGROVE Primary Tenant console)"
      >
        <span className="flex h-7 w-7 items-center justify-center rounded border border-blue-500/40 bg-blue-500/10 font-mono text-xs font-semibold text-blue-300">
          {initials}
        </span>
        <span className="text-xs text-slate-400">Official Logo Slot</span>
      </div>
    );
  }

  return (
    <div className="flex aspect-video w-full flex-col justify-between rounded-xl border border-dashed border-slate-700/90 bg-gradient-to-br from-[#0E121B] via-[#131824] to-[#0B0F18] p-6">
      <div className="flex items-center justify-between text-xs text-slate-400">
        <span className="font-mono">{name}</span>
        <span>Preview Asset Slot</span>
      </div>
      <div className="my-auto grid grid-cols-3 gap-3 opacity-80">
        <div className="col-span-2 h-20 rounded-lg border border-white/10 bg-white/[0.03] p-3">
          <div className="h-2 w-24 rounded bg-blue-500/40" />
          <div className="mt-3 h-2 w-36 rounded bg-slate-600/50" />
          <div className="mt-2 h-2 w-28 rounded bg-slate-700/50" />
        </div>
        <div className="h-20 rounded-lg border border-white/10 bg-white/[0.03] p-3">
          <div className="h-2 w-12 rounded bg-emerald-500/40" />
          <div className="mt-4 h-7 rounded bg-white/[0.04]" />
        </div>
      </div>
      <p className="text-xs text-slate-400">
        {subtitle || 'Awaiting official product screenshot upload via SAMGROVE Primary Tenant Console.'}
      </p>
    </div>
  );
};
