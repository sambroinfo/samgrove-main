import React, { lazy, Suspense } from 'react';
import { BrowserRouter, Route, Routes } from 'react-router-dom';
import { MotionConfig } from 'framer-motion';
import { AuthProvider } from './context/AuthContext';
import { LocaleProvider } from './context/LocaleContext';
import { SiteHeader } from './components/layout/SiteHeader';
import { SiteFooter } from './components/layout/SiteFooter';

const HomePage = lazy(() => import('./pages/HomePage').then((module) => ({ default: module.HomePage })));
const ProductsPage = lazy(() => import('./pages/ProductsPage').then((module) => ({ default: module.ProductsPage })));
const ProductDetailPage = lazy(() => import('./pages/ProductDetailPage').then((module) => ({ default: module.ProductDetailPage })));
const LicensingPortalPage = lazy(() => import('./pages/LicensingPortalPage').then((module) => ({ default: module.LicensingPortalPage })));
const ArchitecturePage = lazy(() => import('./pages/ArchitecturePage').then((module) => ({ default: module.ArchitecturePage })));
const ConsoleShell = lazy(() => import('./pages/console/ConsoleShell').then((module) => ({ default: module.ConsoleShell })));

export const App: React.FC = () => {
  return (
    <MotionConfig reducedMotion="user">
      <AuthProvider>
        <LocaleProvider>
          <BrowserRouter>
            <div className="flex min-h-screen flex-col overflow-x-hidden bg-[#090B10] text-slate-100">
              <SiteHeader />
              <main className="flex-1">
                <Suspense
                  fallback={
                    <div className="mx-auto flex min-h-[50vh] max-w-7xl items-center justify-center px-6 text-sm text-slate-400">
                      Loading SAMGROVE…
                    </div>
                  }
                >
                  <Routes>
                    <Route path="/" element={<HomePage />} />
                    <Route path="/products" element={<ProductsPage />} />
                    <Route path="/products/:slug" element={<ProductDetailPage />} />
                    <Route path="/licensing" element={<LicensingPortalPage />} />
                    <Route path="/architecture" element={<ArchitecturePage />} />
                    <Route path="/console/*" element={<ConsoleShell />} />
                  </Routes>
                </Suspense>
              </main>
              <SiteFooter />
            </div>
          </BrowserRouter>
        </LocaleProvider>
      </AuthProvider>
    </MotionConfig>
  );
};

export default App;
