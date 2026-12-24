import React, { useEffect, useRef, useState } from 'react';
import { Link, useNavigate, useRouterState } from '@tanstack/react-router';
import { useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  BookOpen,
  Compass,
  Download,
  Globe,
  HelpCircle,
  Keyboard,
  Layers,
  Moon,
  PanelLeft,
  PanelLeftClose,
  PanelRight,
  PanelRightClose,
  Settings,
  Shield,
  Sparkles,
  Sun,
  X,
} from 'lucide-react';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { NetLockLogo } from '@/components/brand/NetLockLogo';
import { SpotlightTourOverlay } from '@/components/guide/SpotlightTourOverlay';
import { useTranslation } from '@/core/i18n/useTranslation';
import {
  applyGlobalShortcuts,
  checkForAppUpdate,
  downloadAndInstallUpdate,
  isTauriRuntime,
  listenOpenAnalytics,
  listenShortcutTriggered,
  listenTaskbarWidgetChanged,
  listenUpdateProgress,
  syncTaskbarWidgetSettings,
  syncTrayPreferences,
} from '@/core/ipc/client';
import {
  QUERY_KEYS,
  useHostStatusQuery,
  useLiveTelemetrySync,
  useNetLockMutations,
  useSnapshotQuery,
} from '@/core/query/useNetLockData';
import { useTourStore } from '@/core/store/useTourStore';
import { useUIStore } from '@/core/store/useUIStore';
import { useUpdaterStore } from '@/core/store/useUpdaterStore';
import { isDarkTheme } from '@/core/theme/palette';
import type { SystemSnapshot, TaskbarWidgetConfig } from '@/types/ipc';
import { GlobalControlBar } from './GlobalControlBar';
import { ServiceStatusBanner } from './ServiceStatusBanner';

interface AppShellProps {
  children: React.ReactNode;
}

export const AppShell: React.FC<AppShellProps> = ({ children }) => {
  const { t, language, isRtl } = useTranslation();
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const startTour = useTourStore((s) => s.startTour);
  const { updateSettings } = useNetLockMutations();

  const updateSettingsRef = useRef(updateSettings);
  updateSettingsRef.current = updateSettings;

  const {
    theme,
    customColors,
    sidebarCollapsed,
    autoCheckUpdates,
    autoInstallUpdates,
    shortcuts,
    toggleSidebarCollapsed,
    toggleTheme,
    toggleLanguage,
  } = useUIStore();

  const {
    installing,
    latestRelease,
    progress,
    dismissedVersion,
    setChecking,
    setInstalling,
    setLatestRelease,
    setProgress,
    setLastError,
    dismissVersionBanner,
  } = useUpdaterStore();

  const [shortcutToast, setShortcutToast] = useState<string | null>(null);
  const toastTimerRef = useRef<number | null>(null);
  const startupCheckDoneRef = useRef(false);
  const lastWidgetConfigKeyRef = useRef('');
  const lastTrayLocaleRef = useRef('');

  const dark = isDarkTheme(theme, customColors.canvasBg);
  const hostStatusQuery = useHostStatusQuery();
  const connected = hostStatusQuery.data?.connection.connected ?? false;
  const snapshotQuery = useSnapshotQuery(connected);
  useLiveTelemetrySync();

  // Sync tray locale strictly when the UI language changes (and once at startup).
  useEffect(() => {
    if (!isTauriRuntime() || lastTrayLocaleRef.current === language) return;
    lastTrayLocaleRef.current = language;
    void syncTrayPreferences({ locale: language }).catch(() => {
      if (lastTrayLocaleRef.current === language) {
        lastTrayLocaleRef.current = '';
      }
    });
  }, [language]);

  const snapSettings = snapshotQuery.data?.settings;
  const hasSnapSettings = Boolean(snapSettings);
  const widgetEnabled = snapSettings?.taskbar_widget_enabled ?? false;
  const widgetMetric: TaskbarWidgetConfig['metric'] =
    snapSettings?.taskbar_widget_metric === 'session' ||
    snapSettings?.taskbar_widget_metric === 'month'
      ? snapSettings.taskbar_widget_metric
      : 'today';
  const widgetShowTotal = snapSettings?.taskbar_widget_show_total ?? true;
  const widgetOffsetX = snapSettings?.taskbar_widget_offset_x ?? 0;
  const widgetOffsetY = snapSettings?.taskbar_widget_offset_y ?? 0;
  const widgetSpeedUnit: TaskbarWidgetConfig['speed_unit'] =
    snapSettings?.taskbar_widget_speed_unit === 'bits' ? 'bits' : 'bytes';
  const widgetUnitMode: TaskbarWidgetConfig['unit_mode'] =
    snapSettings?.taskbar_widget_unit_mode === 'kb' ||
    snapSettings?.taskbar_widget_unit_mode === 'mb'
      ? snapSettings.taskbar_widget_unit_mode
      : 'auto';
  const widgetFixedWidth = snapSettings?.taskbar_widget_fixed_width ?? true;
  const widgetLayout: TaskbarWidgetConfig['layout'] =
    snapSettings?.taskbar_widget_layout === 'vertical' ? 'vertical' : 'horizontal';
  const widgetShowCpu = snapSettings?.taskbar_widget_show_cpu ?? false;
  const widgetShowRam = snapSettings?.taskbar_widget_show_ram ?? false;
  const widgetShowSparkline = snapSettings?.taskbar_widget_show_sparkline ?? false;
  const widgetMultiMonitor = snapSettings?.taskbar_widget_multi_monitor ?? false;
  const widgetFloatingMode = snapSettings?.taskbar_widget_floating_mode ?? false;
  const widgetClickThrough = snapSettings?.taskbar_widget_click_through ?? false;
  const widgetAutoHideOffline = snapSettings?.taskbar_widget_auto_hide_offline ?? true;
  const widgetTheme = dark ? 'dark' : 'light';

  // Keep native Win32 taskbar widget synchronized, deduplicating identical configs.
  useEffect(() => {
    if (!isTauriRuntime()) return;
    if (connected && !hasSnapSettings) return;
    const config: TaskbarWidgetConfig = {
      enabled: widgetEnabled,
      metric: widgetMetric,
      show_total: widgetShowTotal,
      offset_x: widgetOffsetX,
      offset_y: widgetOffsetY,
      locale: language,
      theme: widgetTheme,
      speed_unit: widgetSpeedUnit,
      unit_mode: widgetUnitMode,
      fixed_width: widgetFixedWidth,
      layout: widgetLayout,
      show_cpu: widgetShowCpu,
      show_ram: widgetShowRam,
      show_sparkline: widgetShowSparkline,
      multi_monitor: widgetMultiMonitor,
      floating_mode: widgetFloatingMode,
      click_through: widgetClickThrough,
      auto_hide_offline: widgetAutoHideOffline,
    };
    const configKey = JSON.stringify(config);
    if (lastWidgetConfigKeyRef.current === configKey) return;
    lastWidgetConfigKeyRef.current = configKey;
    void syncTaskbarWidgetSettings(config).catch(() => {
      if (lastWidgetConfigKeyRef.current === configKey) {
        lastWidgetConfigKeyRef.current = '';
      }
    });
  }, [
    connected,
    hasSnapSettings,
    widgetEnabled,
    widgetMetric,
    widgetShowTotal,
    widgetOffsetX,
    widgetOffsetY,
    language,
    widgetTheme,
    widgetSpeedUnit,
    widgetUnitMode,
    widgetFixedWidth,
    widgetLayout,
    widgetShowCpu,
    widgetShowRam,
    widgetShowSparkline,
    widgetMultiMonitor,
    widgetFloatingMode,
    widgetClickThrough,
    widgetAutoHideOffline,
  ]);

  // Apply persisted global hotkeys cleanly on startup & whenever edited in Settings
  useEffect(() => {
    if (!isTauriRuntime()) return;
    void applyGlobalShortcuts(shortcuts).catch(() => {});
  }, [shortcuts]);

  // Listen to global hotkey actions, updater download progress, taskbar widget changes, and analytics jump.
  useEffect(() => {
    if (!isTauriRuntime()) return;
    let active = true;
    const unlisteners: Array<() => void> = [];

    const registerUnlisten = (fn: () => void) => {
      if (!active) {
        fn();
      } else {
        unlisteners.push(fn);
      }
    };

    const setup = async () => {
      const unlistenShortcut = await listenShortcutTriggered((ev) => {
        if (!active) return;
        void queryClient.invalidateQueries({ queryKey: QUERY_KEYS.snapshot });
        void queryClient.invalidateQueries({ queryKey: QUERY_KEYS.hostStatus });

        const isAr = useUIStore.getState().language === 'ar';
        let msg = '';
        if (ev.action === 'toggle_unblock_all') {
          msg =
            ev.value === 'paused'
              ? isAr
                ? 'الاختصار: تم إيقاف الحظر (فتح الاتصال للكل)'
                : 'Hotkey: Blocking Paused (All apps unblocked)'
              : isAr
                ? 'الاختصار: تم إعادة تفعيل الحظر الفوري'
                : 'Hotkey: Whitelist Guard Re-enabled';
        } else if (ev.action === 'toggle_update_block') {
          msg =
            ev.value === 'enabled'
              ? isAr
                ? 'الاختصار: تم تفعيل حظر تحديثات ويندوز'
                : 'Hotkey: Windows Update Block Enabled'
              : isAr
                ? 'الاختصار: تم إيقاف حظر تحديثات ويندوز'
                : 'Hotkey: Windows Update Block Disabled';
        }
        if (msg) {
          setShortcutToast(msg);
          if (toastTimerRef.current !== null) {
            window.clearTimeout(toastTimerRef.current);
          }
          toastTimerRef.current = window.setTimeout(() => {
            if (active) setShortcutToast(null);
            toastTimerRef.current = null;
          }, 3200);
        }
      });
      registerUnlisten(unlistenShortcut);
      if (!active) return;

      const unlistenProgress = await listenUpdateProgress((prog) => {
        if (!active) return;
        setProgress(prog);
        if (prog.stage === 'error') {
          setInstalling(false);
          if (prog.message) setLastError(prog.message);
        }
      });
      registerUnlisten(unlistenProgress);
      if (!active) return;

      const unlistenWidget = await listenTaskbarWidgetChanged((cfg) => {
        if (!active) return;
        const currentSnap = queryClient.getQueryData<SystemSnapshot | null>(QUERY_KEYS.snapshot);
        if (!currentSnap?.settings) return;
        updateSettingsRef.current.mutate({
          ...currentSnap.settings,
          taskbar_widget_enabled: cfg.enabled,
          taskbar_widget_metric: cfg.metric,
          taskbar_widget_show_total: cfg.show_total,
          taskbar_widget_offset_x: cfg.offset_x,
          taskbar_widget_offset_y: cfg.offset_y,
        });
      });
      registerUnlisten(unlistenWidget);
      if (!active) return;

      const unlistenAnalytics = await listenOpenAnalytics(() => {
        if (!active) return;
        void navigate({ to: '/analytics' });
      });
      registerUnlisten(unlistenAnalytics);
    };

    void setup();

    return () => {
      active = false;
      for (const fn of unlisteners) {
        fn();
      }
      if (toastTimerRef.current !== null) {
        window.clearTimeout(toastTimerRef.current);
        toastTimerRef.current = null;
      }
    };
  }, [queryClient, navigate, setInstalling, setLastError, setProgress]);

  // Silent background check for new GitHub releases shortly after boot
  useEffect(() => {
    if (!isTauriRuntime() || !autoCheckUpdates || startupCheckDoneRef.current) return;
    let active = true;
    const timer = window.setTimeout(async () => {
      if (!active || startupCheckDoneRef.current) return;
      startupCheckDoneRef.current = true;
      try {
        setChecking(true);
        const res = await checkForAppUpdate();
        if (!active) return;
        setLatestRelease(res);
        setLastError(null);
        if (
          res.update_available &&
          autoInstallUpdates &&
          res.download_url &&
          !useUpdaterStore.getState().installing
        ) {
          setInstalling(true);
          await downloadAndInstallUpdate({
            downloadUrl: res.download_url,
            version: res.latest_version,
            expectedSha256: res.expected_sha256,
            assetSizeBytes: res.asset_size_bytes,
          });
        }
      } catch {
        // Silent background failure when offline; manual check displays errors cleanly
      } finally {
        if (active) setChecking(false);
      }
    }, 6000);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [autoCheckUpdates, autoInstallUpdates, setChecking, setInstalling, setLastError, setLatestRelease]);

  const handleInstallBannerUpdate = async () => {
    if (!latestRelease?.download_url || installing) return;
    setInstalling(true);
    setLastError(null);
    try {
      await downloadAndInstallUpdate({
        downloadUrl: latestRelease.download_url,
        version: latestRelease.latest_version,
        expectedSha256: latestRelease.expected_sha256,
        assetSizeBytes: latestRelease.asset_size_bytes,
      });
    } catch (err) {
      setInstalling(false);
      setLastError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleToggleLanguage = () => {
    toggleLanguage();
    const nextLocale = useUIStore.getState().language;
    const currentSnap = queryClient.getQueryData<SystemSnapshot | null>(QUERY_KEYS.snapshot);
    if (connected && currentSnap?.settings) {
      updateSettingsRef.current.mutate({
        ...currentSnap.settings,
        locale: nextLocale,
      });
    }
  };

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

  const CollapseIcon = isRtl
    ? sidebarCollapsed
      ? PanelRight
      : PanelRightClose
    : sidebarCollapsed
      ? PanelLeft
      : PanelLeftClose;

  const showUpdateBanner =
    Boolean(latestRelease?.update_available) &&
    dismissedVersion !== latestRelease?.latest_version;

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

        {/* End: Connection Badge + Quick AR/EN + Theme + Guided Tour + Guide + Settings */}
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
            onClick={() => startTour(0)}
            title={t.quickTourTooltip}
            className="inline-flex items-center gap-1 h-8 px-2.5 rounded-xl border border-[var(--primary-color)]/35 bg-[var(--primary-soft)] text-xs font-bold text-[var(--primary-color)] hover:opacity-90 transition-opacity"
          >
            <Sparkles className="w-3.5 h-3.5 shrink-0" />
            <span className="hidden lg:inline">{t.startInteractiveTourBtn}</span>
          </button>

          <button
            type="button"
            onClick={handleToggleLanguage}
            title={t.languageLabel}
            aria-label={t.languageLabel}
            className="inline-flex items-center gap-1 h-8 px-2.5 rounded-xl border border-[var(--surface-border)] text-xs font-bold text-[var(--foreground)] hover:bg-slate-500/10 transition-colors"
          >
            <Globe className="w-3.5 h-3.5 text-[var(--primary-color)]" />
            <span>{language === 'ar' ? 'AR' : 'EN'}</span>
          </button>

          <button
            type="button"
            onClick={toggleTheme}
            title={t.themeModeLabel}
            aria-label={t.themeModeLabel}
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
          aria-label={isRtl ? 'التنقل الجانبي' : 'Sidebar Navigation'}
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
                  {t.coreSectionLabel}
                </span>
              )}
              <button
                type="button"
                onClick={toggleSidebarCollapsed}
                title={
                  isRtl
                    ? sidebarCollapsed
                      ? 'توسيع القائمة الجانبية'
                      : 'طي القائمة الجانبية'
                    : sidebarCollapsed
                      ? 'Expand sidebar'
                      : 'Collapse sidebar'
                }
                aria-label={
                  isRtl
                    ? sidebarCollapsed
                      ? 'توسيع القائمة الجانبية'
                      : 'طي القائمة الجانبية'
                    : sidebarCollapsed
                      ? 'Expand sidebar'
                      : 'Collapse sidebar'
                }
                className="p-1.5 rounded-lg text-[var(--muted-text)] hover:text-[var(--foreground)] hover:bg-slate-500/10 transition-colors"
              >
                <CollapseIcon className="w-4 h-4" />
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
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[var(--muted-text)] truncate">{t.wfpFiltersLabel}</span>
                  <span dir="ltr" className="font-mono font-bold">
                    {snapshotQuery.data?.engine_status.wfp_filter_count ?? 0}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[var(--muted-text)] truncate">{t.windivertShortLabel}</span>
                  <span className="font-semibold shrink-0">
                    {snapshotQuery.data?.engine_status.windivert_status.state === 'active'
                      ? t.statusActive
                      : snapshotQuery.data?.engine_status.windivert_status.state ===
                          'standby_no_rules'
                        ? t.statusStandby
                        : t.statusFallback}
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

        {/* Inner Scrollable Main Content */}
        <div
          className="flex-1 min-w-0 min-h-0 overflow-y-auto overflow-x-hidden pb-20 md:pb-6"
          style={{ scrollbarGutter: 'stable' }}
        >
          <main className="w-full max-w-7xl mx-auto px-3 sm:px-5 lg:px-7 py-4 sm:py-5 flex flex-col gap-4 min-w-0">
            {showUpdateBanner && latestRelease && (
              <div className="rounded-2xl border border-[var(--primary-color)]/45 bg-[var(--primary-soft)] px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
                <div className="flex items-center gap-2.5 min-w-0 flex-1">
                  <Download className="w-4 h-4 text-[var(--primary-color)] shrink-0" />
                  <div className="min-w-0">
                    <span className="font-black text-[var(--foreground)]">
                      {t.updateAvailableBadge}: v{latestRelease.latest_version}
                    </span>
                    {progress && installing && (
                      <span className="ms-2 font-mono text-[11px] text-[var(--primary-color)]">
                        {progress.stage === 'verifying'
                          ? t.verifyingUpdateLabel
                          : progress.stage === 'launching'
                            ? t.launchingUpdateLabel
                            : `${t.downloadingUpdateLabel} ${progress.percent}%`}
                      </span>
                    )}
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  {latestRelease.download_url && (
                    <Button
                      size="xs"
                      variant="primary"
                      disabled={installing}
                      onClick={() => void handleInstallBannerUpdate()}
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>{t.installUpdateNowBtn}</span>
                    </Button>
                  )}
                  <button
                    type="button"
                    disabled={installing}
                    onClick={() => dismissVersionBanner(latestRelease.latest_version)}
                    className="p-1 rounded-lg text-[var(--muted-text)] hover:text-[var(--foreground)]"
                    aria-label={t.closeLabel}
                  >
                    <X className="w-4 h-4" />
                  </button>
                </div>
              </div>
            )}

            <ServiceStatusBanner
              hostStatus={hostStatusQuery.data}
              engineStatus={snapshotQuery.data?.engine_status}
              firewallMode={snapshotQuery.data?.settings.firewall_mode}
            />
            {pathname === '/' && (
              <GlobalControlBar snapshot={snapshotQuery.data} connected={connected} />
            )}
            <div className="min-w-0 flex-1">{children}</div>
          </main>
        </div>
      </div>

      {/* Narrow Screen Bottom Nav (< 768px) */}
      <nav
        aria-label={isRtl ? 'التنقل السفلي' : 'Mobile Navigation'}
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

      {/* Shortcut Action Notification Toast */}
      {shortcutToast && (
        <div className="fixed bottom-20 md:bottom-4 end-4 z-[90] flex items-center gap-2 rounded-xl border border-[var(--primary-color)]/45 bg-[var(--surface-card)] px-3.5 py-2.5 text-xs font-bold text-[var(--foreground)] shadow-xl">
          <Keyboard className="w-4 h-4 text-[var(--primary-color)] shrink-0" />
          <span>{shortcutToast}</span>
        </div>
      )}

      {/* Interactive Multi-Screen Spotlight Guided Tour Overlay */}
      <SpotlightTourOverlay />
    </div>
  );
};
