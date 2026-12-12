import React, { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRightLeft,
  CheckCircle2,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  verifyEntitlementTokenClient,
  verifyEntitlementTokenWithKeyset,
  type TrustedKeySummary,
  type VerifiedTokenResult,
} from '../lib/licenseVerifier';

interface PublicKeyApiResponse {
  algorithm: string;
  issuer: string;
  audience: string;
  keyId: string;
  activeKeyId: string;
  signingAvailable: boolean;
  signingReason: string;
  verificationConfigured: boolean;
  keyIdMatchesActiveKey?: boolean;
  trustedKeysConfigErrors?: string[];
  publicKeyPem: string;
  trustedKeys: TrustedKeySummary[];
  sampleInstallation?: {
    licenseKey: string;
    installationUuid: string;
    domain: string;
    branchCode: string;
  } | null;
}

export const LicensingPortalPage: React.FC = () => {
  const [authority, setAuthority] = useState<PublicKeyApiResponse | null>(null);
  const [manualPublicKeyPem, setManualPublicKeyPem] = useState('');
  const [useManualKey, setUseManualKey] = useState(false);
  const [tokenInput, setTokenInput] = useState('');
  const [verifyResult, setVerifyResult] = useState<VerifiedTokenResult | null>(null);
  const [loadingSample, setLoadingSample] = useState(false);
  const [sampleError, setSampleError] = useState<string | null>(null);

  // Installation Activation Tester State
  const [licenseKey, setLicenseKey] = useState('SGLIC-BIKRIBOLT-2026-PADMA01');
  const [installUuid, setInstallUuid] = useState<string>(() => crypto.randomUUID());
  const [installType, setInstallType] = useState<'cloud' | 'self_hosted'>('self_hosted');
  const [domain, setDomain] = useState('branch2.padmaretail.example');
  const [branchCode, setBranchCode] = useState('CTG-02');
  const [activationStatus, setActivationStatus] = useState<{
    ok: boolean;
    message: string;
  } | null>(null);

  // Online Validation Tester State
  const [valLicenseKey, setValLicenseKey] = useState('SGLIC-BIKRIBOLT-2026-PADMA01');
  const [valUuid, setValUuid] = useState('4b18e0e4-2d63-44c2-b505-e42c60c9615b');
  const [valDomain, setValDomain] = useState('erp.padmaretail.example');
  const [valResult, setValResult] = useState<Record<string, unknown> | null>(null);
  const [valError, setValError] = useState<string | null>(null);

  // Domain / Ownership / Installation Transfer Request State
  const [txLicenseKey, setTxLicenseKey] = useState('SGLIC-BIKRIBOLT-2026-PADMA01');
  const [txUuid, setTxUuid] = useState('4b18e0e4-2d63-44c2-b505-e42c60c9615b');
  const [txType, setTxType] = useState<
    'domain_change' | 'ownership_transfer' | 'installation_transfer'
  >('domain_change');
  const [txEmail, setTxEmail] = useState('ops@padmaretail.example');
  const [txTargetValue, setTxTargetValue] = useState('pos.padmaretail.example');
  const [txReason, setTxReason] = useState('Migrating storefront to new primary domain.');
  const [txResult, setTxResult] = useState<Record<string, unknown> | null>(null);
  const [txError, setTxError] = useState<string | null>(null);

  useEffect(() => {
    fetch('/api/licensing/public-key')
      .then((res) => res.json())
      .then((data: PublicKeyApiResponse) => {
        setAuthority(data);
        if (data.publicKeyPem) {
          setManualPublicKeyPem(data.publicKeyPem);
        } else {
          setUseManualKey(true);
        }
        if (data.sampleInstallation) {
          setValLicenseKey(data.sampleInstallation.licenseKey);
          setValUuid(data.sampleInstallation.installationUuid);
          setValDomain(data.sampleInstallation.domain);
          setTxLicenseKey(data.sampleInstallation.licenseKey);
          setTxUuid(data.sampleInstallation.installationUuid);
        }
      })
      .catch(() => {});
  }, []);

  const handleLoadSampleToken = async () => {
    setLoadingSample(true);
    setSampleError(null);
    try {
      const res = await fetch('/api/licensing/sample-token');
      const data = await res.json();
      if (!res.ok) {
        setSampleError(
          data.error || 'Server signing key is unavailable. Signing is not simulated.'
        );
        return;
      }
      if (data.token) {
        setTokenInput(data.token);
        const verified = useManualKey
          ? await verifyEntitlementTokenClient(data.token, manualPublicKeyPem)
          : await verifyEntitlementTokenWithKeyset(data.token, authority?.trustedKeys ?? []);
        setVerifyResult(verified);
      }
    } catch (err) {
      setSampleError(err instanceof Error ? err.message : 'Unable to request sample token.');
    } finally {
      setLoadingSample(false);
    }
  };

  const handleVerifyToken = async () => {
    if (!tokenInput.trim()) return;
    if (useManualKey) {
      const res = await verifyEntitlementTokenClient(tokenInput, manualPublicKeyPem);
      setVerifyResult(res);
      return;
    }
    const res = await verifyEntitlementTokenWithKeyset(tokenInput, authority?.trustedKeys ?? []);
    setVerifyResult(res);
  };

  const handleActivateInstall = async (e: React.FormEvent) => {
    e.preventDefault();
    setActivationStatus(null);
    try {
      const res = await fetch('/api/licensing/activate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          licenseKey,
          installationUuid: installUuid,
          installationType: installType,
          domain,
          branchCode,
          branchName: `${branchCode} Branch`,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setActivationStatus({ ok: false, message: data.error || 'Activation rejected.' });
        return;
      }
      setTokenInput(data.token);
      const verified = useManualKey
        ? await verifyEntitlementTokenClient(data.token, manualPublicKeyPem)
        : await verifyEntitlementTokenWithKeyset(data.token, authority?.trustedKeys ?? []);
      setVerifyResult(verified);
      setActivationStatus({
        ok: true,
        message: `Installation activated and signed JWS token ${data.tokenId} issued (kid: ${data.keyId}).`,
      });
    } catch (err) {
      setActivationStatus({
        ok: false,
        message: err instanceof Error ? err.message : 'Activation request failed.',
      });
    }
  };

  const handleOnlineValidate = async (e: React.FormEvent) => {
    e.preventDefault();
    setValResult(null);
    setValError(null);
    try {
      const res = await fetch('/api/licensing/validate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          licenseKey: valLicenseKey,
          installationUuid: valUuid,
          domain: valDomain,
          refreshToken: false,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setValError(data.error || data.reason || 'Validation denied.');
        return;
      }
      setValResult(data);
    } catch (err) {
      setValError(err instanceof Error ? err.message : 'Validation check failed.');
    }
  };

  const handleTransferRequest = async (e: React.FormEvent) => {
    e.preventDefault();
    setTxResult(null);
    setTxError(null);
    try {
      const res = await fetch('/api/licensing/transfer-requests', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          licenseKey: txLicenseKey,
          installationUuid: txUuid.trim() ? txUuid.trim() : undefined,
          requestType: txType,
          requestedByEmail: txEmail,
          requestedValue: txTargetValue,
          reason: txReason,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setTxError(data.error || 'Unable to submit transfer request.');
        return;
      }
      setTxResult(data);
    } catch (err) {
      setTxError(err instanceof Error ? err.message : 'Transfer request failed.');
    }
  };

  return (
    <div className="mx-auto max-w-7xl px-4 py-10 sm:px-6 sm:py-12">
      <div className="border-b border-white/[0.08] pb-8">
        <p className="text-xs font-medium text-violet-400">
          Independent Architecture Component · RFC 7515 EdDSA (Ed25519)
        </p>
        <h1 className="mt-2 font-display text-3xl font-bold tracking-tight text-white sm:text-4xl">
          SAMGROVE Central Licensing Authority
        </h1>
        <p className="mt-3 max-w-3xl text-sm leading-relaxed text-slate-300">
          Logically separated from individual tenant business data. Manages Cloud SaaS and client-hosted Self-Hosted installations, branch limits, domain transfer approvals, independent update/support terms, and asymmetric JWS tokens with up to 30 days offline verification grace.
        </p>

        {authority && (
          <div className="mt-6 grid gap-3 sm:grid-cols-3">
            <div className="rounded-lg border border-white/10 bg-[#131824] p-3.5">
              <p className="text-[11px] uppercase tracking-wider text-slate-400">Active Signing Key ID</p>
              <p className="mt-1 font-mono text-xs font-semibold text-white">
                {authority.activeKeyId}
              </p>
            </div>
            <div className="rounded-lg border border-white/10 bg-[#131824] p-3.5">
              <p className="text-[11px] uppercase tracking-wider text-slate-400">
                Verification Public Key
              </p>
              <p
                className={`mt-1 text-xs font-semibold ${
                  authority.verificationConfigured ? 'text-emerald-400' : 'text-amber-300'
                }`}
              >
                {authority.verificationConfigured
                  ? 'Trusted SPKI Public Key Configured'
                  : 'Awaiting SPKI PEM Public Key'}
              </p>
            </div>
            <div className="rounded-lg border border-white/10 bg-[#131824] p-3.5">
              <p className="text-[11px] uppercase tracking-wider text-slate-400">
                Server Signing Secret
              </p>
              <p
                className={`mt-1 text-xs font-semibold ${
                  authority.signingAvailable ? 'text-emerald-400' : 'text-amber-300'
                }`}
              >
                {authority.signingAvailable
                  ? 'Loaded from Deployment Secrets'
                  : 'Unavailable (Signing Disabled — No Simulation)'}
              </p>
            </div>
          </div>
        )}
      </div>

      <div className="mt-8 grid gap-8 lg:grid-cols-12">
        {/* Left: Trusted Public Key Registry + Offline JWS Verifier */}
        <div className="min-w-0 space-y-6 lg:col-span-7">
          <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-4 sm:p-6">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div className="flex items-center gap-2">
                <KeyRound className="h-4 w-4 text-blue-400" />
                <h2 className="font-display text-lg font-semibold text-white">
                  Trusted Verification Key Registry (Rotation Ready)
                </h2>
              </div>
              <a
                href="/api/licensing/jwks.json"
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1.5 font-mono text-xs text-blue-400 hover:text-blue-300"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                /api/licensing/jwks.json
              </a>
            </div>

            <div className="mt-4 space-y-3">
              {(authority?.trustedKeys ?? []).map((k) => (
                <div
                  key={k.kid}
                  className="rounded-lg border border-white/10 bg-[#090B10] p-3.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-xs font-semibold text-white">{k.kid}</span>
                    <span className="font-mono text-[11px] text-slate-400">
                      {k.algorithm} ({k.crv}) · status: {k.status} ·{' '}
                      {k.configured ? 'SPKI configured' : 'SPKI not yet pasted'}
                    </span>
                  </div>
                  <p className="mt-1 text-xs text-slate-400">{k.note}</p>
                  {k.configured && k.jwk && (
                    <pre className="mt-2 whitespace-pre-wrap break-all rounded border border-white/[0.06] bg-[#131824] p-2 font-mono text-[11px] text-emerald-200/90">
                      {JSON.stringify(k.jwk, null, 2)}
                    </pre>
                  )}
                  {k.configured && k.publicKeyPem && (
                    <pre className="mt-2 whitespace-pre-wrap break-all rounded border border-white/[0.06] bg-[#131824] p-2 font-mono text-[11px] text-slate-300">
                      {k.publicKeyPem}
                    </pre>
                  )}
                </div>
              ))}
            </div>

            {authority?.trustedKeysConfigErrors &&
              authority.trustedKeysConfigErrors.length > 0 && (
                <div className="mt-4 flex items-start gap-2.5 rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-200">
                  <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
                  <div className="space-y-1">
                    {authority.trustedKeysConfigErrors.map((errMsg, idx) => (
                      <p key={idx}>{errMsg}</p>
                    ))}
                  </div>
                </div>
              )}

            {authority && !authority.verificationConfigured && (
              <div className="mt-4 flex items-start gap-2.5 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                <span>
                  The trusted verification slot for <strong>{authority.activeKeyId}</strong> is ready, but no SPKI PEM public key has been provided yet. Set <code>SAMGROVE_LICENSE_PUBLIC_KEY</code> or paste your SPKI public key below to verify signed tokens.
                </span>
              </div>
            )}
          </div>

          <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-4 sm:p-6">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="font-display text-lg font-semibold text-white">
                Offline JWS Entitlement Verifier
              </h2>
              <button
                type="button"
                onClick={handleLoadSampleToken}
                disabled={loadingSample}
                className="rounded-lg border border-blue-500/40 bg-blue-500/10 px-3 py-1.5 text-xs font-semibold text-blue-300 hover:bg-blue-500/20 disabled:opacity-50"
              >
                {loadingSample ? 'Requesting Signature...' : 'Request Live Sample BikriBolt JWS'}
              </button>
            </div>

            {sampleError && (
              <div className="mt-3 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
                {sampleError}
              </div>
            )}

            <div className="mt-4 flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs text-slate-400">Verification Key Source</span>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => setUseManualKey(false)}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium ${
                    !useManualKey
                      ? 'bg-blue-600 text-white'
                      : 'border border-white/10 text-slate-300 hover:text-white'
                  }`}
                >
                  Trusted Key Registry (by kid)
                </button>
                <button
                  type="button"
                  onClick={() => setUseManualKey(true)}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium ${
                    useManualKey
                      ? 'bg-blue-600 text-white'
                      : 'border border-white/10 text-slate-300 hover:text-white'
                  }`}
                >
                  Manual SPKI PEM Input
                </button>
              </div>
            </div>

            {useManualKey && (
              <div className="mt-3">
                <label htmlFor="manual-spki-input" className="block text-xs text-slate-400">
                  Ed25519 SPKI Public Key PEM (never enter a private key here)
                </label>
                <textarea
                  id="manual-spki-input"
                  rows={4}
                  value={manualPublicKeyPem}
                  onChange={(e) => setManualPublicKeyPem(e.target.value)}
                  placeholder="-----BEGIN PUBLIC KEY-----&#10;...&#10;-----END PUBLIC KEY-----"
                  className="mt-1.5 w-full rounded-lg border border-white/10 bg-[#090B10] p-3 font-mono text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
                />
              </div>
            )}

            <label htmlFor="jws-token-input" className="mt-4 block text-xs text-slate-400">
              Signed JWS Compact Token (verified locally in browser via WebCrypto Ed25519)
            </label>
            <textarea
              id="jws-token-input"
              rows={4}
              value={tokenInput}
              onChange={(e) => setTokenInput(e.target.value)}
              placeholder="Paste a signed SAMGROVE EdDSA JWS entitlement token..."
              className="mt-1.5 w-full rounded-lg border border-white/10 bg-[#090B10] p-3 font-mono text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
            />

            <div className="mt-3 flex justify-end">
              <button
                type="button"
                onClick={handleVerifyToken}
                disabled={!tokenInput.trim() || (useManualKey && !manualPublicKeyPem.trim())}
                className="rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-500 disabled:opacity-50"
              >
                Verify Signature Offline
              </button>
            </div>

            {verifyResult && (
              <div
                className={`mt-4 rounded-lg border p-4 ${
                  verifyResult.valid
                    ? 'border-emerald-500/40 bg-emerald-500/10'
                    : 'border-red-500/40 bg-red-500/10'
                }`}
              >
                <div className="flex items-center gap-2 text-sm font-semibold">
                  {verifyResult.valid ? (
                    <>
                      <ShieldCheck className="h-4 w-4 text-emerald-400" />
                      <span className="text-emerald-200">
                        Cryptographic Signature Valid · kid: {verifyResult.verifiedByKid ?? 'unknown'} · Offline Grace Remaining: {verifyResult.remainingGraceHours}h
                      </span>
                    </>
                  ) : (
                    <>
                      <ShieldAlert className="h-4 w-4 text-red-400" />
                      <span className="text-red-200">{verifyResult.error}</span>
                    </>
                  )}
                </div>

                {verifyResult.valid && verifyResult.payload && (
                  <pre className="mt-3 max-h-72 overflow-auto rounded border border-white/10 bg-[#090B10] p-3 font-mono text-xs text-slate-200">
                    {JSON.stringify(verifyResult.payload, null, 2)}
                  </pre>
                )}
              </div>
            )}
          </div>
        </div>

        {/* Right: Activation + Online Validation + Policy Guardrails */}
        <div className="min-w-0 space-y-6 lg:col-span-5">
          <form
            onSubmit={handleActivateInstall}
            className="rounded-xl border border-white/[0.08] bg-[#131824] p-4 sm:p-6"
          >
            <h2 className="font-display text-lg font-semibold text-white">
              Installation Activation Endpoint Test
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              Tests capacity checks, Cloud vs Self-Hosted domain limits, and server-side Ed25519 JWS signing (requires <code>SAMGROVE_LICENSE_PRIVATE_KEY</code> secret).
            </p>

            <div className="mt-4 space-y-3">
              <div>
                <label htmlFor="act-key" className="block text-xs font-medium text-slate-300">
                  License Key
                </label>
                <input
                  id="act-key"
                  type="text"
                  required
                  value={licenseKey}
                  onChange={(e) => setLicenseKey(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 font-mono text-xs text-white"
                />
              </div>
              <div>
                <label htmlFor="act-uuid" className="block text-xs font-medium text-slate-300">
                  Installation UUID
                </label>
                <div className="mt-1 flex gap-2">
                  <input
                    id="act-uuid"
                    type="text"
                    required
                    value={installUuid}
                    onChange={(e) => setInstallUuid(e.target.value)}
                    className="w-full rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 font-mono text-xs text-white"
                  />
                  <button
                    type="button"
                    onClick={() => setInstallUuid(crypto.randomUUID())}
                    className="shrink-0 rounded-lg border border-white/15 px-3 text-xs text-slate-300 hover:text-white"
                  >
                    New UUID
                  </button>
                </div>
              </div>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label htmlFor="act-type" className="block text-xs font-medium text-slate-300">
                    Deployment Type
                  </label>
                  <select
                    id="act-type"
                    value={installType}
                    onChange={(e) => setInstallType(e.target.value as 'cloud' | 'self_hosted')}
                    className="mt-1 w-full rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-xs text-white"
                  >
                    <option value="self_hosted">Self-Hosted</option>
                    <option value="cloud">Cloud SaaS</option>
                  </select>
                </div>
                <div>
                  <label htmlFor="act-branch" className="block text-xs font-medium text-slate-300">
                    Branch Code
                  </label>
                  <input
                    id="act-branch"
                    type="text"
                    required
                    value={branchCode}
                    onChange={(e) => setBranchCode(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 font-mono text-xs text-white"
                  />
                </div>
              </div>
              <div>
                <label htmlFor="act-domain" className="block text-xs font-medium text-slate-300">
                  Registered Domain
                </label>
                <input
                  id="act-domain"
                  type="text"
                  required
                  value={domain}
                  onChange={(e) => setDomain(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 font-mono text-xs text-white"
                />
              </div>
            </div>

            {activationStatus && (
              <div
                className={`mt-4 rounded-lg border px-3 py-2 text-xs ${
                  activationStatus.ok
                    ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200'
                    : 'border-red-500/40 bg-red-500/10 text-red-200'
                }`}
              >
                {activationStatus.message}
              </div>
            )}

            <button
              type="submit"
              className="mt-4 w-full rounded-lg bg-violet-600 py-2.5 text-xs font-semibold text-white hover:bg-violet-500"
            >
              Activate & Sign Entitlement Token
            </button>
          </form>

          {/* Online License Validation / Heartbeat Endpoint */}
          <form
            onSubmit={handleOnlineValidate}
            className="rounded-xl border border-white/[0.08] bg-[#131824] p-6"
          >
            <div className="flex items-center gap-2">
              <Activity className="h-4 w-4 text-emerald-400" />
              <h2 className="font-display text-lg font-semibold text-white">
                Online Installation Heartbeat Check
              </h2>
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Queries <code>POST /api/licensing/validate</code> to check license status, domain lock, and separate software/update/support entitlements.
            </p>
            <div className="mt-4 space-y-2.5">
              <input
                type="text"
                aria-label="Validation License Key"
                value={valLicenseKey}
                onChange={(e) => setValLicenseKey(e.target.value)}
                className="w-full rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 font-mono text-xs text-white"
              />
              <input
                type="text"
                aria-label="Validation Installation UUID"
                value={valUuid}
                onChange={(e) => setValUuid(e.target.value)}
                className="w-full rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 font-mono text-xs text-white"
              />
              <input
                type="text"
                aria-label="Validation Registered Domain"
                value={valDomain}
                onChange={(e) => setValDomain(e.target.value)}
                className="w-full rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 font-mono text-xs text-white"
              />
            </div>

            {valError && (
              <div className="mt-3 rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-200">
                {valError}
              </div>
            )}

            {valResult && (
              <pre className="mt-3 max-h-48 overflow-auto rounded-lg border border-emerald-500/30 bg-[#090B10] p-3 font-mono text-[11px] text-emerald-200">
                {JSON.stringify(valResult, null, 2)}
              </pre>
            )}

            <button
              type="submit"
              className="mt-4 w-full rounded-lg border border-emerald-500/40 bg-emerald-500/10 py-2 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/20"
            >
              Run Online Validation Check
            </button>
          </form>

          {/* Client Domain / Ownership / Installation Transfer Request */}
          <form
            onSubmit={handleTransferRequest}
            className="rounded-xl border border-white/[0.08] bg-[#131824] p-6"
          >
            <div className="flex items-center gap-2">
              <ArrowRightLeft className="h-4 w-4 text-blue-400" />
              <h2 className="font-display text-lg font-semibold text-white">
                Domain / Transfer Approval Request
              </h2>
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Domain, installation, or ownership changes require SAMGROVE owner approval via <code>POST /api/licensing/transfer-requests</code>.
            </p>
            <div className="mt-4 space-y-2.5">
              <input
                type="text"
                required
                aria-label="Transfer License Key"
                value={txLicenseKey}
                onChange={(e) => setTxLicenseKey(e.target.value)}
                className="w-full rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 font-mono text-xs text-white"
              />
              <input
                type="text"
                aria-label="Transfer Installation UUID"
                value={txUuid}
                onChange={(e) => setTxUuid(e.target.value)}
                placeholder="Installation UUID (optional for ownership transfer)"
                className="w-full rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 font-mono text-xs text-white"
              />
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                <select
                  aria-label="Transfer Request Type"
                  value={txType}
                  onChange={(e) =>
                    setTxType(
                      e.target.value as
                        | 'domain_change'
                        | 'ownership_transfer'
                        | 'installation_transfer'
                    )
                  }
                  className="w-full rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-xs text-white"
                >
                  <option value="domain_change">Domain Change</option>
                  <option value="installation_transfer">Installation Transfer</option>
                  <option value="ownership_transfer">Ownership Transfer</option>
                </select>
                <input
                  type="email"
                  required
                  aria-label="Requested By Email"
                  value={txEmail}
                  onChange={(e) => setTxEmail(e.target.value)}
                  className="w-full rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-xs text-white"
                />
              </div>
              <input
                type="text"
                required
                aria-label="New Target Value"
                value={txTargetValue}
                onChange={(e) => setTxTargetValue(e.target.value)}
                placeholder="New domain, owner email, or target UUID"
                className="w-full rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 font-mono text-xs text-white"
              />
              <input
                type="text"
                required
                aria-label="Transfer Reason"
                value={txReason}
                onChange={(e) => setTxReason(e.target.value)}
                placeholder="Business reason for transfer approval"
                className="w-full rounded-lg border border-white/10 bg-[#090B10] px-3 py-2 text-xs text-white"
              />
            </div>

            {txError && (
              <div className="mt-3 rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-200">
                {txError}
              </div>
            )}

            {txResult && (
              <pre className="mt-3 max-h-44 overflow-auto rounded-lg border border-blue-500/30 bg-[#090B10] p-3 font-mono text-[11px] text-blue-200">
                {JSON.stringify(txResult, null, 2)}
              </pre>
            )}

            <button
              type="submit"
              className="mt-4 w-full rounded-lg border border-blue-500/40 bg-blue-500/10 py-2 text-xs font-semibold text-blue-200 hover:bg-blue-500/20"
            >
              Submit Transfer Request for Approval
            </button>
          </form>

          <div className="rounded-xl border border-white/[0.08] bg-[#131824] p-6">
            <h3 className="font-display text-base font-semibold text-white">
              Security & Key Separation Boundary
            </h3>
            <ul className="mt-3 space-y-2 text-xs leading-relaxed text-slate-300">
              <li className="flex items-start gap-2">
                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                <span>
                  Signing uses PKCS8 Ed25519 private material strictly inside server deployment secrets and refuses to simulate tokens when absent.
                </span>
              </li>
              <li className="flex items-start gap-2">
                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                <span>
                  Public verification keys are published separately via JWKS with explicit key IDs (<code>samgrove-license-2026-01</code>) for zero-downtime rotation.
                </span>
              </li>
            </ul>
          </div>
        </div>
      </div>
    </div>
  );
};
