import React from 'react';
import { BrowserRouter, Route, Routes } from 'react-router-dom';
import { MotionConfig } from 'framer-motion';
import { SpeedInsights } from '@vercel/speed-insights/react';
import { AuthProvider } from './context/AuthContext';
import { LocaleProvider } from './context/LocaleContext';
import { SiteHeader } from './components/layout/SiteHeader';
import { SiteFooter } from './components/layout/SiteFooter';
import { HomePage } from './pages/HomePage';
import { ProductsPage } from './pages/ProductsPage';
import { ProductDetailPage } from './pages/ProductDetailPage';
import { LicensingPortalPage } from './pages/LicensingPortalPage';
import { ArchitecturePage } from './pages/ArchitecturePage';
import { ConsoleShell } from './pages/console/ConsoleShell';

export const App: React.FC = () => {
  return (
    <MotionConfig reducedMotion="user">
      <AuthProvider>
        <LocaleProvider>
          <BrowserRouter>
            <div className="flex min-h-screen flex-col overflow-x-hidden bg-[#090B10] text-slate-100">
              <SiteHeader />
              <main className="flex-1">
                <Routes>
                  <Route path="/" element={<HomePage />} />
                  <Route path="/products" element={<ProductsPage />} />
                  <Route path="/products/:slug" element={<ProductDetailPage />} />
                  <Route path="/licensing" element={<LicensingPortalPage />} />
                  <Route path="/architecture" element={<ArchitecturePage />} />
                  <Route path="/console/*" element={<ConsoleShell />} />
                </Routes>
              </main>
              <SiteFooter />
            </div>
            <SpeedInsights />
          </BrowserRouter>
        </LocaleProvider>
      </AuthProvider>
    </MotionConfig>
  );
};

export default App;
