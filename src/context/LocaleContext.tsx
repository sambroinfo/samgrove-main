import React, { createContext, useContext, useState } from 'react';
import { COPY, formatCurrency, type CurrencyCode, type LocaleCode } from '../domain/i18n';

interface LocaleContextValue {
  locale: LocaleCode;
  currency: CurrencyCode;
  setLocale: (locale: LocaleCode) => void;
  setCurrency: (currency: CurrencyCode) => void;
  copy: (typeof COPY)[LocaleCode];
  formatPrice: (bdt: number, usd: number) => string;
}

const LocaleContext = createContext<LocaleContextValue | null>(null);

export const LocaleProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [locale, setLocale] = useState<LocaleCode>('en');
  const [currency, setCurrency] = useState<CurrencyCode>('BDT');

  const formatPrice = (bdt: number, usd: number) => {
    return currency === 'BDT' ? formatCurrency(bdt, 'BDT') : formatCurrency(usd, 'USD');
  };

  return (
    <LocaleContext.Provider
      value={{
        locale,
        currency,
        setLocale,
        setCurrency,
        copy: COPY[locale],
        formatPrice,
      }}
    >
      {children}
    </LocaleContext.Provider>
  );
};

export function useLocale() {
  const ctx = useContext(LocaleContext);
  if (!ctx) throw new Error('useLocale must be used inside LocaleProvider.');
  return ctx;
}
