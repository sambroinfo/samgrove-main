export type LocaleCode = 'en' | 'bn';
export type CurrencyCode = 'BDT' | 'USD';

export function formatCurrency(amount: number, currency: CurrencyCode): string {
  if (currency === 'BDT') {
    return `৳${amount.toLocaleString('en-BD')}`;
  }
  return `$${amount.toLocaleString('en-US')}`;
}

export const COPY = {
  en: {
    attribution: 'SAMGROVE — A Technology Brand of SR Tech & Communication.',
    nav: {
      ecosystem: 'Ecosystem',
      products: 'Products',
      licensing: 'Licensing',
      architecture: 'Architecture',
      console: 'Console',
    },
    hero: {
      eyebrow: 'Bangladesh · International SaaS Infrastructure',
      headline: 'Unified multi-tenant business operating system and central licensing authority.',
      subheadline:
        'Built by SR Tech & Communication to run SAMGROVE operations, isolate enterprise client tenants, power physical and digital commerce, and govern cryptographic software entitlements across Cloud and Self-Hosted deployments.',
      primaryCta: 'Explore Product Suite',
      secondaryCta: 'Open Central Licensing',
    },
    sections: {
      foundationTitle: 'Engineered as one modular system, isolated from the database upward.',
      productsTitle: 'Production Software Suite',
      productsSubtitle:
        'Four flagship platforms built on the SAMGROVE core, with configurable catalog slots for upcoming releases.',
      inquiryTitle: 'Request Enterprise Provisioning or Licensing',
      inquirySubmit: 'Submit Provisioning Request',
    },
  },
  bn: {
    attribution: 'SAMGROVE — এসআর টেক অ্যান্ড কমিউনিকেশন-এর একটি প্রযুক্তি ব্র্যান্ড।',
    nav: {
      ecosystem: 'ইকোসিস্টেম',
      products: 'সফটওয়্যার',
      licensing: 'লাইসেন্সিং',
      architecture: 'আর্কিটেকচার',
      console: 'কনসোল',
    },
    hero: {
      eyebrow: 'বাংলাদেশ · আন্তর্জাতিক SaaS অবকাঠামো',
      headline: 'একীভূত মাল্টি-টেন্যান্ট বিজনেস অপারেটিং সিস্টেম এবং কেন্দ্রীয় লাইসেন্সিং কর্তৃপক্ষ।',
      subheadline:
        'SAMGROVE-এর নিজস্ব পরিচালনা, এন্টারপ্রাইজ ক্লায়েন্ট টেন্যান্ট আইসোলেশন, ফিজিক্যাল ও ডিজিটাল কমার্স এবং ক্লাউড ও সেলফ-হোস্টেড ক্রিপ্টোগ্রাফিক সফটওয়্যার লাইসেন্সিং পরিচালনার জন্য এসআর টেক অ্যান্ড কমিউনিকেশন কর্তৃক নির্মিত।',
      primaryCta: 'সফটওয়্যার স্যুট দেখুন',
      secondaryCta: 'সেন্ট্রাল লাইসেন্সিং',
    },
    sections: {
      foundationTitle: 'ডাটাবেস স্তর থেকে সম্পূর্ণ পৃথক ও মডিউলার মাল্টি-টেন্যান্ট আর্কিটেকচার।',
      productsTitle: 'সফটওয়্যার প্রোডাক্ট স্যুট',
      productsSubtitle:
        'SAMGROVE কোর প্ল্যাটফর্মে নির্মিত চারটি ফ্ল্যাগশিপ সফটওয়্যার এবং ভবিষ্যৎ প্রোডাক্টের জন্য কনফিগারযোগ্য স্লট।',
      inquiryTitle: 'এন্টারপ্রাইজ টেন্যান্ট বা সফটওয়্যার লাইসেন্সের জন্য আবেদন করুন',
      inquirySubmit: 'প্রভিশনিং অনুরোধ পাঠান',
    },
  },
} as const;
