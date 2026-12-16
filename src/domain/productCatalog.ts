export const INITIAL_PRODUCTS = [
  {
    slug: 'campus-suite',
    name: 'Campus Suite',
    tagline: 'Education Management',
    taglineBn: 'শিক্ষা প্রতিষ্ঠান ব্যবস্থাপনা',
    category: 'Education SaaS',
    description:
      'End-to-end academic, admissions, attendance, examination, tuition billing, and guardian portal suite engineered for schools, colleges, and multi-campus universities in Bangladesh and globally.',
    descriptionBn:
      'স্কুল, কলেজ ও মাল্টি-ক্যাম্পাস বিশ্ববিদ্যালয়ের জন্য ভর্তি, উপস্থিতি, পরীক্ষা, টিউশন বিলিং এবং অভিভাবক পোর্টালসহ সম্পূর্ণ শিক্ষা ব্যবস্থাপনা সফটওয়্যার।',
    basePricingBdt: 15000,
    basePricingUsd: 149,
    features: [
      'Multi-campus academic calendar, class & section orchestration',
      'Automated fee invoicing with local MFS & card reconciliation slots',
      'Guardian, faculty, and student role-isolated portals',
      'Bangla & English transcript, certificate, and report generation',
    ],
    modules: ['company_org', 'crm_pipeline', 'finance_accounting', 'notifications_comm', 'analytics_reporting'],
    sortOrder: 1,
  },
  {
    slug: 'bohor',
    name: 'Bohor',
    tagline: 'Fleet and Office Transport Management',
    taglineBn: 'ফ্লিট ও অফিস ট্রান্সপোর্ট ব্যবস্থাপনা',
    category: 'Logistics & Mobility',
    description:
      'Operational command platform for corporate employee shuttles, commercial vehicle fleets, driver dispatch, fuel/maintenance ledgers, route scheduling, and branch transport compliance.',
    descriptionBn:
      'কর্পোরেট অফিস শাটল, বাণিজ্যিক যানবাহন ফ্লিট, ড্রাইভার ডিসপ্যাচ, জ্বালানি ও মেইনটেন্যান্স হিসাব এবং রুট সিডিউলিংয়ের জন্য সমন্বিত প্ল্যাটফর্ম।',
    basePricingBdt: 18000,
    basePricingUsd: 179,
    features: [
      'Vehicle registry, fitness/insurance expiry alerts, and driver rosters',
      'Daily trip dispatch, route optimization, and passenger manifests',
      'Fuel consumption, toll, and workshop expense accounting',
      'Multi-branch fleet allocation under centralized company licensing',
    ],
    modules: ['company_org', 'hrm_employees', 'finance_accounting', 'courier_shipping', 'analytics_reporting'],
    sortOrder: 2,
  },
  {
    slug: 'sebakit',
    name: 'Sebakit',
    tagline: 'Clinic and Healthcare Management',
    taglineBn: 'ক্লিনিক ও হেলথকেয়ার ব্যবস্থাপনা',
    category: 'Healthcare SaaS',
    description:
      'Clinical workflow platform covering patient registration, doctor appointments, digital prescriptions, diagnostic lab routing, pharmacy inventory, and multi-branch clinic billing.',
    descriptionBn:
      'রোগী নিবন্ধন, চিকিৎসক অ্যাপয়েন্টমেন্ট, ডিজিটাল প্রেসক্রিপশন, ডায়াগনস্টিক ল্যাব, ফার্মেসি ইনভেন্টরি এবং মাল্টি-ব্রাঞ্চ ক্লিনিক বিলিং সিস্টেম।',
    basePricingBdt: 20000,
    basePricingUsd: 199,
    features: [
      'OPD queue orchestration and specialist chamber scheduling',
      'Integrated diagnostic test tracking and structured lab reports',
      'Pharmacy batch/expiry inventory with automated reorder thresholds',
      'Strict tenant & branch access control for clinical patient records',
    ],
    modules: ['company_org', 'customer_management', 'inventory_warehouse', 'finance_accounting', 'security_audit'],
    sortOrder: 3,
  },
  {
    slug: 'bikribolt',
    name: 'BikriBolt',
    tagline: 'eCommerce Management',
    taglineBn: 'ই-কমার্স ব্যবস্থাপনা',
    category: 'Commerce & Retail',
    description:
      'High-throughput physical and digital commerce engine built for multi-branch retail, multi-vendor storefronts, warehouse stock, courier booking, reseller pipelines, and central SAMGROVE licensing.',
    descriptionBn:
      'ফিজিক্যাল ও ডিজিটাল পণ্য, মাল্টি-ভেন্ডর স্টোরফ্রন্ট, ওয়্যারহাউস ইনভেন্টরি, কুরিয়ার বুকিং এবং রিসেলার অপারেশনের জন্য উচ্চ-ক্ষমতাসম্পন্ন ই-কমার্স প্ল্যাটফর্ম।',
    basePricingBdt: 12000,
    basePricingUsd: 119,
    features: [
      'Unified physical, digital, and multi-vendor storefront architecture',
      'Multi-warehouse inventory, order routing, and return workflows',
      'Bangladesh & international currency pricing with Bangla/English storefronts',
      'Cryptographically signed SAMGROVE Cloud & Self-Hosted licensing support',
    ],
    modules: [
      'physical_commerce',
      'digital_commerce',
      'multi_vendor',
      'inventory_warehouse',
      'orders_fulfillment',
      'courier_shipping',
      'theme_domain',
    ],
    sortOrder: 4,
  },
];

export const PUBLIC_CATALOG_PRODUCTS = INITIAL_PRODUCTS.map((product, index) => ({
  id: index + 1,
  ...product,
  logoSlotUrl: null,
  screenshotSlotUrl: null,
  supportedDeploymentTypes: ['cloud', 'self_hosted'],
  isFallback: true,
}));
