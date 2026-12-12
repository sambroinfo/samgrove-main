import React, { useState } from 'react';
import type { BranchItem, LicenseItem, LicensedCompanyItem, ProductItem } from './types';

interface Props {
  idToken: string | null;
  companies: LicensedCompanyItem[];
  products: ProductItem[];
  licenses: LicenseItem[];
  branches: BranchItem[];
  onRefresh: () => Promise<void>;
  onError: (msg: string | null) => void;
}

export const CompaniesProductsTab: React.FC<Props> = ({
  idToken,
  companies,
  products,
  licenses,
  branches,
  onRefresh,
  onError,
}) => {
  const [companyCode, setCompanyCode] = useState('');
  const [companyName, setCompanyName] = useState('');
  const [primaryEmail, setPrimaryEmail] = useState('');
  const [countryCode, setCountryCode] = useState('BD');

  const [prodSlug, setProdSlug] = useState('');
  const [prodName, setProdName] = useState('');
  const [prodTagline, setProdTagline] = useState('');
  const [prodCategory, setProdCategory] = useState('Business SaaS');

  const [branchLicenseId, setBranchLicenseId] = useState(licenses[0]?.id ?? '');
  const [branchCode, setBranchCode] = useState('');
  const [branchName, setBranchName] = useState('');
  const [branchCity, setBranchCity] = useState('Chattogram');

  const handleRegisterCompany = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!idToken) return;
    onError(null);
    const res = await fetch('/api/licensing/admin/companies', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${idToken}`,
      },
      body: JSON.stringify({
        companyCode,
        name: companyName,
        primaryEmail,
        countryCode,
        billingCurrency: countryCode === 'BD' ? 'BDT' : 'USD',
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      onError(data.error || 'Failed to register company.');
      return;
    }
    setCompanyCode('');
    setCompanyName('');
    setPrimaryEmail('');
    await onRefresh();
  };

  const handleCreateProduct = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!idToken) return;
    onError(null);
    const res = await fetch('/api/licensing/admin/products', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${idToken}`,
      },
      body: JSON.stringify({
        slug: prodSlug,
        name: prodName,
        tagline: prodTagline,
        category: prodCategory,
        description: `${prodName} configurable commercial software suite under SAMGROVE.`,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      onError(data.error || 'Failed to add product.');
      return;
    }
    setProdSlug('');
    setProdName('');
    setProdTagline('');
    await onRefresh();
  };

  const handleAddBranch = async (e: React.FormEvent) => {
    e.preventDefault();
    const targetId = branchLicenseId || licenses[0]?.id;
    if (!idToken || !targetId) return;
    onError(null);
    const res = await fetch(`/api/licensing/admin/licenses/${targetId}/branches`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${idToken}`,
      },
      body: JSON.stringify({ branchCode, branchName, city: branchCity, countryCode: 'BD' }),
    });
    const data = await res.json();
    if (!res.ok) {
      onError(data.error || 'Unable to add branch.');
      return;
    }
    setBranchCode('');
    setBranchName('');
    await onRefresh();
  };

  return (
    <div className="space-y-6">
      <div className="grid gap-6 lg:grid-cols-2">
        <form
          onSubmit={handleRegisterCompany}
          className="rounded-xl border border-white/[0.08] bg-[#131824] p-6 space-y-3"
        >
          <h2 className="font-display text-lg font-semibold text-white">
            Register Independent Customer Company
          </h2>
          <p className="text-xs text-slate-400">
            Customer companies exist independently of multi-tenant platform accounts.
          </p>
          <div className="grid gap-3 sm:grid-cols-2">
            <input
              type="text"
              required
              placeholder="Code (e.g. SYLHET-MED)"
              value={companyCode}
              onChange={(e) => setCompanyCode(e.target.value)}
              className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 font-mono text-xs text-white"
            />
            <input
              type="text"
              required
              placeholder="Company Name"
              value={companyName}
              onChange={(e) => setCompanyName(e.target.value)}
              className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-xs text-white"
            />
            <input
              type="email"
              required
              placeholder="Primary Contact Email"
              value={primaryEmail}
              onChange={(e) => setPrimaryEmail(e.target.value)}
              className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-xs text-white"
            />
            <input
              type="text"
              required
              maxLength={4}
              placeholder="Country (BD)"
              value={countryCode}
              onChange={(e) => setCountryCode(e.target.value.toUpperCase())}
              className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 font-mono text-xs text-white"
            />
          </div>
          <button
            type="submit"
            className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500"
          >
            Register Company
          </button>
        </form>

        <form
          onSubmit={handleAddBranch}
          className="rounded-xl border border-white/[0.08] bg-[#131824] p-6 space-y-3"
        >
          <h2 className="font-display text-lg font-semibold text-white">
            Allocate Branch Under License
          </h2>
          <p className="text-xs text-slate-400">
            Enforces purchased branch entitlements per customer company license.
          </p>
          <select
            value={branchLicenseId || licenses[0]?.id || ''}
            onChange={(e) => setBranchLicenseId(e.target.value)}
            className="w-full rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-xs text-white"
          >
            {licenses.map((l) => (
              <option key={l.id} value={l.id}>
                {l.companyName} — {l.licenseKeyMasked ?? l.licenseKey} (limit {l.branchLimit})
              </option>
            ))}
          </select>
          <div className="grid gap-3 sm:grid-cols-3">
            <input
              type="text"
              required
              placeholder="CTG-02"
              value={branchCode}
              onChange={(e) => setBranchCode(e.target.value)}
              className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 font-mono text-xs text-white"
            />
            <input
              type="text"
              required
              placeholder="Chattogram Hub"
              value={branchName}
              onChange={(e) => setBranchName(e.target.value)}
              className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-xs text-white"
            />
            <input
              type="text"
              placeholder="City"
              value={branchCity}
              onChange={(e) => setBranchCity(e.target.value)}
              className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-xs text-white"
            />
          </div>
          <button
            type="submit"
            className="rounded-lg bg-violet-600 px-4 py-2 text-xs font-semibold text-white hover:bg-violet-500"
          >
            Add Branch
          </button>
        </form>
      </div>

      <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-6">
        <h3 className="font-display text-base font-semibold text-white">
          Registered Customer Companies ({companies.length}) & Branches ({branches.length})
        </h3>
        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-white/10 text-slate-400">
                <th className="py-2 pr-4">Code</th>
                <th className="py-2 pr-4">Company Name</th>
                <th className="py-2 pr-4">Primary Email</th>
                <th className="py-2 pr-4">Market / Currency</th>
                <th className="py-2">Tenant Link</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {companies.map((c) => (
                <tr key={c.id}>
                  <td className="py-2.5 pr-4 font-mono text-white">{c.companyCode}</td>
                  <td className="py-2.5 pr-4 text-slate-200">{c.name}</td>
                  <td className="py-2.5 pr-4 text-slate-300">{c.primaryEmail}</td>
                  <td className="py-2.5 pr-4 font-mono text-slate-300">
                    {c.countryCode} · {c.billingCurrency}
                  </td>
                  <td className="py-2.5 font-mono text-[11px] text-slate-400">
                    {c.linkedTenantId ? 'Linked Tenant' : 'Independent Self-Hosted'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-6 space-y-4">
        <h3 className="font-display text-base font-semibold text-white">
          Configurable SAMGROVE Software Products ({products.length})
        </h3>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {products.map((p) => (
            <div key={p.id} className="rounded-lg border border-white/[0.06] bg-[#090B10] p-3.5">
              <p className="text-sm font-semibold text-white">{p.name}</p>
              <p className="text-[11px] text-blue-300">{p.tagline}</p>
              <p className="mt-2 font-mono text-[11px] text-slate-400">
                ৳{p.basePricingBdt.toLocaleString()} / ${p.basePricingUsd}
              </p>
            </div>
          ))}
        </div>

        <form onSubmit={handleCreateProduct} className="grid gap-3 pt-2 sm:grid-cols-5">
          <input
            type="text"
            required
            placeholder="slug (e.g. logistics-pro)"
            value={prodSlug}
            onChange={(e) => setProdSlug(e.target.value)}
            className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 font-mono text-xs text-white"
          />
          <input
            type="text"
            required
            placeholder="Configurable Product Name"
            value={prodName}
            onChange={(e) => setProdName(e.target.value)}
            className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-xs text-white"
          />
          <input
            type="text"
            required
            placeholder="Tagline"
            value={prodTagline}
            onChange={(e) => setProdTagline(e.target.value)}
            className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-xs text-white"
          />
          <input
            type="text"
            required
            placeholder="Category"
            value={prodCategory}
            onChange={(e) => setProdCategory(e.target.value)}
            className="rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-xs text-white"
          />
          <button
            type="submit"
            className="rounded-lg border border-white/20 px-4 py-2 text-xs font-semibold text-white hover:bg-white/10"
          >
            Add Product Slot
          </button>
        </form>
      </div>
    </div>
  );
};
