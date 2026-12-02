import React from 'react';
import { Link, useRouterState } from '@tanstack/react-router';
import {
  Activity,
  BookOpen,
  Compass,
  Globe,
  HelpCircle,
  Layers,
  Moon,
  PanelLeft,
  PanelLeftClose,
  Settings,
  Shield,
  Sun,
} from 'lucide-react';
import { Badge } from '@/components/ui/Badge';
import { NetLockLogo } from '@/components/brand/NetLockLogo';
import { useTranslation } from '@/core/i18n/useTranslation';
import { useHostStatusQuery, useLiveTelemetrySync, useSnapshotQuery } from '@/core/query/useNetLockData';
import { useUIStore } from '@/core/store/useUIStore';
import { isDarkTheme } from '@/core/theme/palette';
import { GlobalControlBar } from './GlobalControlBar';
import { ServiceStatusBanner } from './ServiceStatusBanner';

interface AppShellProps {
  children: React.ReactNode;
}

export const AppShell: React.FC<AppShellProps> = ({ children }) => {
  const { t, language, isRtl } = useTranslation();
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  const {
    theme,
    customColors,
    sidebarCollapsed,
    toggleSidebarCollapsed,
    toggleTheme,
    toggleLanguage,
  } = useUIStore();

  const dark = isDarkTheme(theme, customColors.canvasBg);
  const hostStatusQuery = useHostStatusQuery();
  const connected = hostStatusQuery.data?.connection.connected ?? false;
  const snapshotQuery = useSnapshotQuery(connected);
  useLiveTelemetrySync();

  const navItems = [
    { to: '/', label: t.navDashboard, icon: Shield },
    { to: '/discovery', label: t.navDiscovery, icon: Compass },
    { to: '/profiles', label: t.navProfiles, icon: Layers },
    { to: '/analytics', label: t.navAnalytics, icon: Activity },
    { to: '/settings', label: t.navSettings, icon: Settings },
    { to: '/guide', label: t.navGuide, icon: BookOpen },
  ] as const;

  const activeNav = navItems.find((n) => n.to === pathname) ?? navItems[0];
  const ActiveIcon = activeNav.icon;

  return (
    <div
      dir={isRtl ? 'rtl' : 'ltr'}
      className="h-screen w-screen overflow-hidden flex flex-col bg-[var(--background)] text-[var(--foreground)] transition-colors duration-200"
    >
      {/* Crisp Top Header above workspace scroll region */}
      <header
        className="h-16 shrink-0 z-40 border-b px-3 sm:px-5 lg:px-7 flex items-center justify-between gap-2 transition-colors duration-200"
        style={{
          borderColor: customColors.cardBorder,
          backgroundColor: customColors.cardBg,
        }}
      >
        {/* Start: Brand + Divider + Current View Pill */}
        <div className="flex items-center gap-2 sm:gap-3.5 min-w-0 flex-1">
          <div className="flex items-center gap-2.5 min-w-0 shrink-0">
            <div className="w-9 h-9 rounded-xl border border-[var(--surface-border)] shadow-sm shrink-0 bg-slate-950/75 flex items-center justify-center p-1">
              <NetLockLogo variant="icon" size={26} />
            </div>
            <div className="hidden sm:flex flex-col min-w-0">
              <span className="text-sm font-black tracking-tight text-[var(--foreground)] leading-none">
                {t.brandName}
              </span>
              <span className="text-[10px] text-[var(--muted-text)] truncate max-w-[200px] mt-0.5">
                {t.brandTagline}
              </span>
            </div>
          </div>

          <div className="h-5 w-[1px] bg-[var(--surface-border)] hidden sm:block shrink-0" />

          <div
            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-xl text-xs font-bold border min-w-0 truncate"
            style={{
              backgroundColor: `${customColors.primaryAccent}1A`,
              borderColor: `${customColors.primaryAccent}40`,
              color: customColors.primaryAccent,
            }}
          >
            <ActiveIcon className="w-3.5 h-3.5 shrink-0" />
            <span className="truncate">{activeNav.label}</span>
          </div>
        </div>

        {/* End: Connection Badge + Quick AR/EN + Theme Toggle + Settings */}
        <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
          <Badge variant={connected ? 'success' : 'warning'} className="hidden xs:inline-flex">
            <span
              className={`w-2 h-2 rounded-full ${
                connected ? 'bg-emerald-500 animate-pulse' : 'bg-amber-500'
              }`}
            />
            <span>{connected ? t.serviceConnectedBadge : t.serviceOfflineBadge}</span>
          </Badge>

          <button
            type="button"
            onClick={toggleLanguage}
            title={t.languageLabel}
            className="inline-flex items-center gap-1 h-8 px-2.5 rounded-xl border border-[var(--surface-border)] text-xs font-bold text-[var(--foreground)] hover:bg-slate-500/10 transition-colors"
          >
            <Globe className="w-3.5 h-3.5 text-[var(--primary-color)]" />
            <span>{language === 'ar' ? 'AR' : 'EN'}</span>
          </button>

          <button
            type="button"
            onClick={toggleTheme}
            title={t.themeModeLabel}
            className="w-8 h-8 rounded-xl border border-[var(--surface-border)] flex items-center justify-center text-[var(--foreground)] hover:bg-slate-500/10 transition-colors"
          >
            {dark ? <Sun className="w-4 h-4 text-amber-400" /> : <Moon className="w-4 h-4" />}
          </button>

          <Link
            to="/guide"
            title={t.navGuide}
            className="w-8 h-8 rounded-xl border border-[var(--surface-border)] flex items-center justify-center text-[var(--muted-text)] hover:text-[var(--primary-color)] hover:bg-slate-500/10 transition-colors"
          >
            <HelpCircle className="w-4 h-4" />
          </Link>

          <Link
            to="/settings"
            title={t.navSettings}
            className="w-8 h-8 rounded-xl border border-[var(--surface-border)] flex items-center justify-center text-[var(--muted-text)] hover:text-[var(--foreground)] hover:bg-slate-500/10 transition-colors"
          >
            <Settings className="w-4 h-4" />
          </Link>
        </div>
      </header>

      {/* Middle Workspace Row: Sidebar + Inner Scrollable Page Area */}
      <div className="flex-1 min-h-0 flex overflow-hidden">
        {/* Docked Desktop Sidebar */}
        <aside
          aria-label="Sidebar Navigation"
          className={`hidden md:flex shrink-0 h-full z-30 flex-col justify-between p-3 border-e transition-all duration-300 overflow-y-auto ${
            sidebarCollapsed ? 'w-16 items-center' : 'w-64'
          }`}
          style={{
            borderColor: customColors.cardBorder,
            backgroundColor: customColors.cardBg,
          }}
        >
        <div className="flex flex-col gap-2 w-full">
          <div
            className={`flex items-center ${
              sidebarCollapsed ? 'justify-center' : 'justify-between'
            } px-1 py-1`}
          >
            {!sidebarCollapsed && (
              <span className="text-[10px] font-bold uppercase tracking-wider text-[var(--muted-text)]">
                NETLOCK CORE
              </span>
            )}
            <button
              type="button"
              onClick={toggleSidebarCollapsed}
              className="p-1.5 rounded-lg text-[var(--muted-text)] hover:text-[var(--foreground)] hover:bg-slate-500/10 transition-colors"
            >
              {sidebarCollapsed ? (
                <PanelLeft className="w-4 h-4" />
              ) : (
                <PanelLeftClose className="w-4 h-4" />
              )}
            </button>
          </div>

          <nav className="flex flex-col gap-1 w-full">
            {navItems.map((item) => {
              const Icon = item.icon;
              const isActive = pathname === item.to;
              return (
                <Link
                  key={item.to}
                  to={item.to}
                  title={sidebarCollapsed ? item.label : undefined}
                  className={`flex items-center gap-3 px-3 py-2.5 rounded-xl text-xs font-semibold transition-all border ${
                    sidebarCollapsed ? 'justify-center w-10 h-10 p-0 mx-auto' : ''
                  } ${
                    isActive
                      ? 'shadow-sm'
                      : 'border-transparent text-[var(--muted-text)] hover:text-[var(--foreground)] hover:bg-slate-500/10'
                  }`}
                  style={
                    isActive
                      ? {
                          backgroundColor: `${customColors.primaryAccent}1A`,
                          borderColor: `${customColors.primaryAccent}40`,
                          color: customColors.primaryAccent,
                        }
                      : undefined
                  }
                >
                  <Icon className="w-4 h-4 shrink-0" />
                  {!sidebarCollapsed && <span className="truncate">{item.label}</span>}
                </Link>
              );
            })}
          </nav>
        </div>

        {/* Bottom Engine Mini Summary */}
        <div className="pt-3 border-t border-[var(--surface-border)] w-full">
          {!sidebarCollapsed ? (
            <div className="rounded-xl bg-slate-500/5 border border-[var(--surface-border)] p-2.5 space-y-1.5 text-[11px]">
              <div className="flex items-center justify-between">
                <span className="text-[var(--muted-text)]">WFP Filters</span>
                <span dir="ltr" className="font-mono font-bold">
                  {snapshotQuery.data?.engine_status.wfp_filter_count ?? 0}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-[var(--muted-text)]">WinDivert</span>
                <span className="font-semibold">
                  {snapshotQuery.data?.engine_status.windivert_status.state === 'active'
                    ? 'Active'
                    : snapshotQuery.data?.engine_status.windivert_status.state === 'standby_no_rules'
                      ? 'Standby'
                      : 'Fallback'}
                </span>
              </div>
            </div>
          ) : (
            <div
              className={`w-2.5 h-2.5 rounded-full mx-auto ${
                connected ? 'bg-emerald-500' : 'bg-amber-500'
              }`}
              title={connected ? t.serviceConnectedBadge : t.serviceOfflineBadge}
            />
          )}
        </div>
        </aside>

        {/* Inner Scrollable Main Content (keeps scrollbar inside content area, away from header/sidebar) */}
        <div
          className="flex-1 min-w-0 min-h-0 overflow-y-auto overflow-x-hidden pb-20 md:pb-6"
          style={{ scrollbarGutter: 'stable' }}
        >
          <main className="w-full max-w-7xl mx-auto px-3 sm:px-5 lg:px-7 py-4 sm:py-5 flex flex-col gap-4 min-w-0">
            <ServiceStatusBanner
              hostStatus={hostStatusQuery.data}
              engineStatus={snapshotQuery.data?.engine_status}
              firewallMode={snapshotQuery.data?.settings.firewall_mode}
            />
            <GlobalControlBar snapshot={snapshotQuery.data} connected={connected} />
            <div className="min-w-0 flex-1">{children}</div>
          </main>
        </div>
      </div>

      {/* Narrow Screen Bottom Nav (< 768px) */}
      <nav
        aria-label="Mobile Navigation"
        className="md:hidden fixed bottom-0 left-0 right-0 z-50 border-t px-1.5 py-2 flex items-center justify-between gap-1 overflow-x-auto"
        style={{
          borderColor: customColors.cardBorder,
          backgroundColor: customColors.cardBg,
        }}
      >
        {navItems.map((item) => {
          const Icon = item.icon;
          const active = pathname === item.to;
          return (
            <Link
              key={item.to}
              to={item.to}
              className={`flex flex-col items-center justify-center px-2 py-1 rounded-xl text-[10px] font-semibold transition-all min-w-0 ${
                active ? 'font-bold' : 'text-[var(--muted-text)]'
              }`}
              style={active ? { color: customColors.primaryAccent } : undefined}
            >
              <Icon className="w-4 h-4 mb-0.5 shrink-0" />
              <span className="truncate max-w-[74px]">{item.label}</span>
            </Link>
          );
        })}
      </nav>
    </div>
  );
};
