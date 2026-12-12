export interface ProductItem {
  id: number;
  slug: string;
  name: string;
  tagline: string;
  category: string;
  status: string;
  basePricingBdt: number;
  basePricingUsd: number;
  modules: string[];
}

export interface PlanItem {
  id: number;
  productId: number;
  slug: string;
  name: string;
  licenseType: string;
  updateEntitlementMonths: number;
  supportEntitlementMonths: number;
}

export interface LicensedCompanyItem {
  id: string;
  companyCode: string;
  name: string;
  legalName: string | null;
  primaryEmail: string;
  phone: string | null;
  countryCode: string;
  billingCurrency: string;
  linkedTenantId: string | null;
  status: string;
}

export interface LicenseItem {
  id: string;
  licenseKey: string;
  licenseKeyMasked?: string | null;
  companyId?: string | null;
  companyName: string;
  companyEmail: string;
  productId: number;
  planId: number;
  licenseType: string;
  status: string;
  installationTypeSupport: string;
  cloudInstallLimit: number;
  selfHostedInstallLimit: number;
  cloudDomainLimit: number;
  selfHostedDomainLimit: number;
  branchLimit: number;
  offlineGraceDays: number;
  issuedAt: string;
  expiresAt: string | null;
  updatesUntil: string | null;
  supportUntil: string | null;
  entitledModules: string[];
  entitledAddons: string[];
  suspendedReason?: string | null;
  revokedReason?: string | null;
}

export interface BranchItem {
  id: number;
  licenseId: string;
  branchCode: string;
  branchName: string;
  city: string | null;
  countryCode: string;
  status: string;
}

export interface InstallationItem {
  id: number;
  licenseId: string;
  installationUuid: string;
  installationType: 'cloud' | 'self_hosted';
  domain: string;
  domainVerified: boolean;
  branchCode: string;
  branchName: string;
  appVersion: string;
  environmentLabel: string;
  status: string;
  lastValidatedAt: string;
  validationHealth?: {
    health: string;
    hoursSinceLastValidation: number;
    remainingGraceHours: number;
    effectiveGraceDays: number;
    restrictedReadOnly: boolean;
  } | null;
}

export interface LicenseDomainItem {
  id: number;
  licenseId: string;
  installationId: number | null;
  domain: string;
  deploymentType: string;
  txtRecordName: string;
  verificationToken: string;
  verificationStatus: string;
  approvalStatus: string;
  lastCheckedAt: string | null;
}

export interface TransferItem {
  id: number;
  licenseId: string;
  installationId: number | null;
  requestType: string;
  requestedByEmail: string;
  currentValue: string;
  requestedValue: string;
  reason: string;
  status: string;
}

export interface ModuleCatalogItem {
  id: number;
  productId: number;
  moduleKey: string;
  name: string;
  kind: 'core' | 'module' | 'addon';
  description: string;
  priceBdt: number;
  priceUsd: number;
  defaultUpdateMonths: number;
}

export interface EntitlementItem {
  id: number;
  licenseId: string;
  itemKey: string;
  itemName: string;
  itemKind: 'product' | 'module' | 'addon';
  isCore: boolean;
  status: string;
  purchasedAt: string;
  expiresAt: string | null;
  updatesUntil: string | null;
  supportUntil: string | null;
}

export interface ReleaseItem {
  id: number;
  productId: number;
  version: string;
  channel: string;
  checksumSha256: string;
  minCompatibleVersion: string;
  releaseNotes: string;
  approvalStatus: string;
  createdAt: string;
}

export interface UpdateLogItem {
  id: number;
  licenseId: string;
  installationId: number;
  fromVersion: string;
  toVersion: string;
  checksumVerified: boolean;
  outcome: string;
  createdAt: string;
}

export interface HistoryEventItem {
  id: number;
  licenseId: string;
  eventType: string;
  actorEmail: string | null;
  reason: string | null;
  newState: Record<string, unknown>;
  createdAt: string;
}

export interface ValidationLogItem {
  id: number;
  licenseId: string;
  installationUuid: string;
  eventType: string;
  outcome: string;
  details: Record<string, unknown>;
  createdAt: string;
}

export interface LicensingOverviewData {
  products: ProductItem[];
  plans: PlanItem[];
  companies: LicensedCompanyItem[];
  licenses: LicenseItem[];
  branches: BranchItem[];
  installations: InstallationItem[];
  domains: LicenseDomainItem[];
  moduleCatalog: ModuleCatalogItem[];
  entitlements: EntitlementItem[];
  transfers: TransferItem[];
  releases: ReleaseItem[];
  updateLogs: UpdateLogItem[];
  historyEvents: HistoryEventItem[];
  logs: ValidationLogItem[];
  summaryReport: {
    totalLicenses: number;
    activeLicenses: number;
    suspendedLicenses: number;
    revokedLicenses: number;
    totalCompanies: number;
    totalBranches: number;
    totalInstallations: number;
    cloudInstallations: number;
    selfHostedInstallations: number;
    offlineWarningInstalls: number;
    offlineExpiredInstalls: number;
    pendingTransfers: number;
    pendingDomainApprovals: number;
    pendingReleases: number;
  };
}
