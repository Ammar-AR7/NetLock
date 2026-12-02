import React, { useEffect, useState } from 'react';
import { QueryClientProvider } from '@tanstack/react-query';
import {
  Outlet,
  createHashHistory,
  createRootRoute,
  createRoute,
  createRouter,
} from '@tanstack/react-router';
import { AppShell } from './components/layout/AppShell';
import { getAppQueryClient } from './core/query/queryClient';
import { syncThemeDom, useUIStore } from './core/store/useUIStore';
import { AnalyticsPage } from './pages/AnalyticsPage';
import { DashboardPage } from './pages/DashboardPage';
import { DiscoveryPage } from './pages/DiscoveryPage';
import { GuidePage } from './pages/GuidePage';
import { ProfilesPage } from './pages/ProfilesPage';
import { SettingsPage } from './pages/SettingsPage';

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
        <Outlet />
      </AppShell>
    </RootProviders>
  ),
});

const dashboardRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/',
  component: DashboardPage,
});

const discoveryRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/discovery',
  component: DiscoveryPage,
});

const profilesRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/profiles',
  component: ProfilesPage,
});

const analyticsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/analytics',
  component: AnalyticsPage,
});

const settingsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/settings',
  component: SettingsPage,
});

const guideRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/guide',
  component: GuidePage,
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
