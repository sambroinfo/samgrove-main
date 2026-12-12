import React, { useCallback, useEffect, useState } from 'react';
import { useAuth } from '../../context/AuthContext';

interface TenantModuleRow {
  id: number;
  moduleKey: string;
  enabled: boolean;
  name: string;
  category: string;
  isCore: boolean;
}

interface InquiryRow {
  id: number;
  fullName: string;
  companyName: string;
  email: string;
  countryCode: string;
  productSlug: string;
  deploymentPreference: string;
  message: string;
  status: string;
  createdAt: string;
}

interface ProductAssetRow {
  id: number;
  slug: string;
  name: string;
  logoSlotUrl: string | null;
  screenshotSlotUrl: string | null;
}

export const TenantOperationsView: React.FC = () => {
  const { idToken, actor } = useAuth();
  const [selectedTenantId, setSelectedTenantId] = useState<string>('');
  const [tenantName, setTenantName] = useState('');
  const [tenantType, setTenantType] = useState('');
  const [modules, setModules] = useState<TenantModuleRow[]>([]);
  const [inquiries, setInquiries] = useState<InquiryRow[]>([]);
  const [products, setProducts] = useState<ProductAssetRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [message, setMessage] = useState<string | null>(null);

  useEffect(() => {
    if (!selectedTenantId && actor?.memberships?.length) {
      setSelectedTenantId(actor.memberships[0].tenantId);
    }
  }, [actor, selectedTenantId]);

  const loadWorkspace = useCallback(async () => {
    if (!idToken) return;
    setLoading(true);
    try {
      const headers: Record<string, string> = { Authorization: `Bearer ${idToken}` };
      if (selectedTenantId) headers['x-tenant-id'] = selectedTenantId;
      const res = await fetch('/api/tenant/overview', { headers });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to load tenant workspace.');
      setTenantName(data.tenant?.name ?? '');
      setTenantType(data.tenant?.tenantType ?? '');
      setModules(data.modules ?? []);
      setInquiries(data.inquiries ?? []);
      setProducts(data.products ?? []);
    } catch (err) {
      setMessage(err instanceof Error ? err.message : 'Unable to load workspace.');
    } finally {
      setLoading(false);
    }
  }, [idToken, selectedTenantId]);

  useEffect(() => {
    void loadWorkspace();
  }, [loadWorkspace]);

  const handleToggleModule = async (mod: TenantModuleRow) => {
    if (!idToken || mod.isCore) return;
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${idToken}`,
    };
    if (selectedTenantId) headers['x-tenant-id'] = selectedTenantId;

    const res = await fetch(`/api/tenant/modules/${mod.moduleKey}`, {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ enabled: !mod.enabled }),
    });
    if (res.ok) {
      await loadWorkspace();
    } else {
      const body = await res.json().catch(() => ({}));
      setMessage(body.error || 'Could not update module.');
    }
  };

  const handleSaveAssetSlot = async (
    productId: number,
    logoSlotUrl: string,
    screenshotSlotUrl: string
  ) => {
    if (!idToken) return;
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${idToken}`,
    };
    if (selectedTenantId) headers['x-tenant-id'] = selectedTenantId;

    const res = await fetch(`/api/tenant/products/${productId}/assets`, {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ logoSlotUrl, screenshotSlotUrl }),
    });
    const data = await res.json();
    if (res.ok) {
      setMessage(`Updated official brand asset slots for ${data.name}.`);
      await loadWorkspace();
    } else {
      setMessage(data.error || 'Failed to update asset URLs.');
    }
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-white/[0.08] bg-[#131824] p-6">
        <div>
          <p className="text-xs text-blue-400">
            {tenantType === 'primary'
              ? 'SAMGROVE Primary Tenant Operations'
              : 'Isolated External Company Tenant'}
          </p>
          <h2 className="mt-1 font-display text-2xl font-bold text-white">
            {tenantName || 'Loading workspace...'}
          </h2>
        </div>

        {actor && actor.memberships.length > 1 && (
          <select
            aria-label="Switch Tenant Workspace"
            value={selectedTenantId}
            onChange={(e) => setSelectedTenantId(e.target.value)}
            className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-xs text-white"
          >
            {actor.memberships.map((m) => (
              <option key={m.tenantId} value={m.tenantId}>
                {m.tenantSlug} ({m.roleSlug})
              </option>
            ))}
          </select>
        )}
      </div>

      {message && (
        <div className="rounded-lg border border-blue-500/30 bg-blue-500/10 px-4 py-2.5 text-xs text-blue-200">
          {message}
        </div>
      )}

      {/* Configurable Official Brand Asset Slots (SAMGROVE Primary Tenant) */}
      {products.length > 0 && (
        <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-6">
          <h3 className="font-display text-lg font-semibold text-white">
            Official Software Brand Asset Slots
          </h3>
          <p className="mt-1 text-xs text-slate-400">
            Configure verified logo and screenshot URLs for SAMGROVE software products without distortion or replacement.
          </p>
          <div className="mt-4 space-y-4">
            {products.map((p) => (
              <ProductAssetEditor key={p.id} product={p} onSave={handleSaveAssetSlot} />
            ))}
          </div>
        </div>
      )}

      {/* Inbound Provisioning Inquiries */}
      <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-6">
        <h3 className="font-display text-lg font-semibold text-white">
          Enterprise Inquiries & Leads
        </h3>
        {loading ? (
          <p className="mt-3 text-xs text-slate-400">Loading inquiries...</p>
        ) : inquiries.length === 0 ? (
          <p className="mt-3 text-xs text-slate-400">
            No inquiries recorded yet. Submissions from the public SAMGROVE website appear here.
          </p>
        ) : (
          <div className="mt-4 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-white/10 text-slate-400">
                  <th className="py-2 pr-4 font-medium">Company</th>
                  <th className="py-2 pr-4 font-medium">Contact</th>
                  <th className="py-2 pr-4 font-medium">Product</th>
                  <th className="py-2 pr-4 font-medium">Deployment</th>
                  <th className="py-2 pr-4 font-medium">Scope</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06]">
                {inquiries.map((inq) => (
                  <tr key={inq.id}>
                    <td className="py-2.5 pr-4 font-medium text-white">
                      {inq.companyName} ({inq.countryCode})
                    </td>
                    <td className="py-2.5 pr-4 text-slate-300">
                      {inq.fullName} · {inq.email}
                    </td>
                    <td className="py-2.5 pr-4 font-mono text-blue-300">{inq.productSlug}</td>
                    <td className="py-2.5 pr-4 text-slate-300">{inq.deploymentPreference}</td>
                    <td className="py-2.5 pr-4 text-slate-400">{inq.message}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* 30 Modular Capabilities Matrix */}
      <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-6">
        <h3 className="font-display text-lg font-semibold text-white">
          Modular Ecosystem Configuration ({modules.length} Modules)
        </h3>
        <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {modules.map((mod) => (
            <div
              key={mod.moduleKey}
              className="flex items-center justify-between rounded-lg border border-white/[0.06] bg-[#090B10] px-3.5 py-2.5"
            >
              <div>
                <p className="text-xs font-medium text-white">{mod.name}</p>
                <p className="text-[11px] text-slate-500">
                  {mod.category} {mod.isCore ? '· Core' : ''}
                </p>
              </div>
              <button
                type="button"
                disabled={mod.isCore}
                onClick={() => void handleToggleModule(mod)}
                className={`rounded px-2.5 py-1 text-[11px] font-semibold transition-colors ${
                  mod.enabled
                    ? 'bg-emerald-600/20 text-emerald-300'
                    : 'bg-slate-800 text-slate-400 hover:text-white'
                } disabled:opacity-60`}
              >
                {mod.enabled ? 'Enabled' : 'Disabled'}
              </button>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};

const ProductAssetEditor: React.FC<{
  product: ProductAssetRow;
  onSave: (id: number, logo: string, screenshot: string) => Promise<void>;
}> = ({ product, onSave }) => {
  const [logo, setLogo] = useState(product.logoSlotUrl ?? '');
  const [screenshot, setScreenshot] = useState(product.screenshotSlotUrl ?? '');
  const [saving, setSaving] = useState(false);

  return (
    <div className="grid items-center gap-3 rounded-lg border border-white/[0.06] bg-[#090B10] p-3 sm:grid-cols-12">
      <div className="sm:col-span-2">
        <p className="text-xs font-semibold text-white">{product.name}</p>
      </div>
      <div className="sm:col-span-4">
        <input
          type="url"
          placeholder="Official Logo URL"
          aria-label={`${product.name} logo URL`}
          value={logo}
          onChange={(e) => setLogo(e.target.value)}
          className="w-full rounded border border-white/10 bg-[#131824] px-2.5 py-1.5 text-xs text-white"
        />
      </div>
      <div className="sm:col-span-4">
        <input
          type="url"
          placeholder="Official Screenshot URL"
          aria-label={`${product.name} screenshot URL`}
          value={screenshot}
          onChange={(e) => setScreenshot(e.target.value)}
          className="w-full rounded border border-white/10 bg-[#131824] px-2.5 py-1.5 text-xs text-white"
        />
      </div>
      <div className="sm:col-span-2 flex justify-end">
        <button
          type="button"
          disabled={saving}
          onClick={async () => {
            setSaving(true);
            await onSave(product.id, logo, screenshot);
            setSaving(false);
          }}
          className="rounded bg-blue-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-50"
        >
          {saving ? 'Saving...' : 'Save Slots'}
        </button>
      </div>
    </div>
  );
};
