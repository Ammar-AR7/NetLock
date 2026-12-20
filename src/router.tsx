import React, { Suspense, useEffect, useState } from 'react';
import { QueryClientProvider } from '@tanstack/react-query';
import {
  Outlet,
  createHashHistory,
  createRootRoute,
  createRoute,
  createRouter,
} from '@tanstack/react-router';
import { AppShell } from './components/layout/AppShell';
import { useTranslation } from './core/i18n/useTranslation';
import { getAppQueryClient } from './core/query/queryClient';
import { syncThemeDom, useUIStore } from './core/store/useUIStore';

const loadDashboardPage = () =>
  import('./pages/DashboardPage').then((m) => ({ default: m.DashboardPage }));
const loadDiscoveryPage = () =>
  import('./pages/DiscoveryPage').then((m) => ({ default: m.DiscoveryPage }));
const loadProfilesPage = () =>
  import('./pages/ProfilesPage').then((m) => ({ default: m.ProfilesPage }));
const loadAnalyticsPage = () =>
  import('./pages/AnalyticsPage').then((m) => ({ default: m.AnalyticsPage }));
const loadSettingsPage = () =>
  import('./pages/SettingsPage').then((m) => ({ default: m.SettingsPage }));
const loadGuidePage = () =>
  import('./pages/GuidePage').then((m) => ({ default: m.GuidePage }));

const LazyDashboardPage = React.lazy(loadDashboardPage);
const LazyDiscoveryPage = React.lazy(loadDiscoveryPage);
const LazyProfilesPage = React.lazy(loadProfilesPage);
const LazyAnalyticsPage = React.lazy(loadAnalyticsPage);
const LazySettingsPage = React.lazy(loadSettingsPage);
const LazyGuidePage = React.lazy(loadGuidePage);

function PageLoadingSkeleton() {
  const { t } = useTranslation();
  return (
    <div
      role="status"
      aria-live="polite"
      aria-label={t.loadingPageLabel}
      className="space-y-4 animate-pulse"
    >
      <div className="h-20 rounded-2xl border border-[var(--surface-border)] bg-[var(--surface-card)]/70" />
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3">
        <div className="h-24 rounded-2xl border border-[var(--surface-border)] bg-[var(--surface-card)]/70" />
        <div className="h-24 rounded-2xl border border-[var(--surface-border)] bg-[var(--surface-card)]/70" />
        <div className="h-24 rounded-2xl border border-[var(--surface-border)] bg-[var(--surface-card)]/70" />
        <div className="h-24 rounded-2xl border border-[var(--surface-border)] bg-[var(--surface-card)]/70" />
      </div>
      <div className="h-64 rounded-2xl border border-[var(--surface-border)] bg-[var(--surface-card)]/70" />
    </div>
  );
}

function ThemeDomSync() {
  const theme = useUIStore((s) => s.theme);
  const language = useUIStore((s) => s.language);
  const fontSize = useUIStore((s) => s.fontSize);
  const fontFamily = useUIStore((s) => s.fontFamily);
  const primaryColor = useUIStore((s) => s.primaryColor);
  const customColors = useUIStore((s) => s.customColors);

  useEffect(() => {
    syncThemeDom({
      theme,
      language,
      fontSize,
      fontFamily,
      primaryColor,
      customColors,
    });
  }, [theme, language, fontSize, fontFamily, primaryColor, customColors]);

  useEffect(() => {
    const onDragStart = (e: DragEvent) => {
      const target = e.target as HTMLElement | null;
      if (!target?.closest?.('[draggable="true"]')) {
        e.preventDefault();
      }
    };
    const onContextMenu = (e: MouseEvent) => {
      const target = e.target as HTMLElement | null;
      const isEditable =
        target?.matches?.('input, textarea, select, [contenteditable="true"]') ||
        target?.closest?.('input, textarea, select, [contenteditable="true"]');
      if (!isEditable) {
        e.preventDefault();
      }
    };
    window.addEventListener('dragstart', onDragStart);
    window.addEventListener('contextmenu', onContextMenu);
    return () => {
      window.removeEventListener('dragstart', onDragStart);
      window.removeEventListener('contextmenu', onContextMenu);
    };
  }, []);

  return null;
}

function RootProviders({ children }: { children: React.ReactNode }) {
  const [queryClient] = useState(() => getAppQueryClient());
  return (
    <QueryClientProvider client={queryClient}>
      <ThemeDomSync />
      {children}
    </QueryClientProvider>
  );
}

const rootRoute = createRootRoute({
  component: () => (
    <RootProviders>
      <AppShell>
        <Suspense fallback={<PageLoadingSkeleton />}>
          <Outlet />
        </Suspense>
      </AppShell>
    </RootProviders>
  ),
});

const dashboardRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/',
  loader: async () => {
    await loadDashboardPage();
  },
  component: LazyDashboardPage,
});

const discoveryRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/discovery',
  loader: async () => {
    await loadDiscoveryPage();
  },
  component: LazyDiscoveryPage,
});

const profilesRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/profiles',
  loader: async () => {
    await loadProfilesPage();
  },
  component: LazyProfilesPage,
});

const analyticsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/analytics',
  loader: async () => {
    await loadAnalyticsPage();
  },
  component: LazyAnalyticsPage,
});

const settingsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/settings',
  loader: async () => {
    await loadSettingsPage();
  },
  component: LazySettingsPage,
});

const guideRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/guide',
  loader: async () => {
    await loadGuidePage();
  },
  component: LazyGuidePage,
});

const routeTree = rootRoute.addChildren([
  dashboardRoute,
  discoveryRoute,
  profilesRoute,
  analyticsRoute,
  settingsRoute,
  guideRoute,
]);

export const router = createRouter({
  routeTree,
  history: createHashHistory(),
  defaultPreload: 'intent',
});

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router;
  }
}
