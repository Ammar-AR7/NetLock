import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  BellRing,
  Check,
  CheckCircle2,
  Download,
  Gauge,
  Keyboard,
  Lock,
  PackagePlus,
  Palette,
  Play,
  RefreshCw,
  RotateCcw,
  Settings as SettingsIcon,
  ShieldCheck,
  Terminal,
  Trash2,
  Wrench,
  X,
} from 'lucide-react';
import { useShallow } from 'zustand/react/shallow';
import { AdvancedRulesSection } from '@/components/settings/AdvancedRulesSection';
import { Badge } from '@/components/ui/Badge';
import { NetLockLogo } from '@/components/brand/NetLockLogo';
import { Button } from '@/components/ui/Button';
import { Card } from '@/components/ui/Card';
import { ColorPickerPopover } from '@/components/ui/ColorPickerPopover';
import { ConfirmModal } from '@/components/ui/ConfirmModal';
import { FeatureTooltip } from '@/components/ui/FeatureTooltip';
import { Input } from '@/components/ui/Input';
import { PageIntroBanner } from '@/components/ui/PageIntroBanner';
import { Switch } from '@/components/ui/Switch';
import { useTranslation } from '@/core/i18n/useTranslation';
import {
  checkForAppUpdate,
  downloadAndInstallUpdate,
  fetchAppVersion,
  getGlobalShortcutsStatus,
  isTauriRuntime,
  previewAlertPopup,
  runServiceAction,
  setAutostartEnabled,
  syncTaskbarWidgetSettings,
} from '@/core/ipc/client';
import {
  useHostStatusQuery,
  useNetLockMutations,
  useSnapshotQuery,
} from '@/core/query/useNetLockData';
import { useTourStore } from '@/core/store/useTourStore';
import { useUIStore } from '@/core/store/useUIStore';
import { useUpdaterStore } from '@/core/store/useUpdaterStore';
import { TOUR_STEPS } from '@/core/tour/tourSteps';
import {
  THEME_PRESETS,
  getPaletteContrastReport,
  isDarkTheme,
  type SupportedFontFamily,
  type SupportedTheme,
} from '@/core/theme/palette';
import { formatBytes } from '@/core/utils/format';
import type {
  AppSettings,
  CoreGuardrail,
  GlobalShortcutsStatus,
  ServiceAction,
  ShortcutBindState,
} from '@/types/ipc';

type WidgetMetric = 'today' | 'session' | 'month';

const BASELINE_GUARDRAILS: CoreGuardrail[] = [
  {
    id: 'guard_loopback',
    name: 'Loopback (127.0.0.1 / ::1)',
    name_ar: 'الاتصال المحلي (Loopback)',
    category: 'loopback',
    description:
      'Always permits localhost IPC and local loopback sockets so desktop apps and Tauri never break.',
    description_ar: 'يسمح دائماً باتصالات الشبكة المحلية لضمان عمل التطبيقات والواجهة دون انقطاع.',
    immutable: true,
    executables: [],
    ports: [],
    active: true,
  },
  {
    id: 'guard_dhcp',
    name: 'Windows DHCP Client',
    name_ar: 'عميل DHCP لنظام ويندوز',
    category: 'dhcp',
    description: 'Permits DHCP lease renewal on UDP ports 67/68 and 546/547 via svchost.exe.',
    description_ar: 'يسمح بتجديد عنوان IP تلقائياً عبر منافذ DHCP الأساسية.',
    immutable: true,
    executables: ['C:\\Windows\\System32\\svchost.exe'],
    ports: [67, 68, 546, 547],
    active: true,
  },
  {
    id: 'guard_dns_client',
    name: 'Windows DNS Client (Dnscache)',
    name_ar: 'عميل DNS الأساسي',
    category: 'dns_client',
    description: 'Permits system DNS resolution (UDP/TCP 53) via Windows DNS Client service.',
    description_ar: 'يسمح بحل أسماء النطاقات عبر خدمة DNS الأساسية في النظام.',
    immutable: true,
    executables: ['C:\\Windows\\System32\\svchost.exe'],
    ports: [53],
    active: true,
  },
  {
    id: 'guard_rdp',
    name: 'Remote Desktop Safety (RDP)',
    name_ar: 'حماية سطح المكتب البعيد (RDP)',
    category: 'rdp',
    description:
      'Protects port 3389 remote administration sessions from accidental firewall lockout.',
    description_ar: 'يحمي جلسات سطح المكتب البعيد على المنفذ 3389 من الانقطاع المفاجئ.',
    immutable: true,
    executables: ['C:\\Windows\\System32\\svchost.exe'],
    ports: [3389],
    active: true,
  },
  {
    id: 'guard_cloudflare_warp',
    name: 'Cloudflare WARP Tunnel',
    name_ar: 'نفق Cloudflare WARP',
    category: 'cloudflare_warp',
    description:
      'Permits warp-svc.exe & Cloudflare WARP tunnel transport (UDP 2408/500/1701/4500/443) while WFP still blocks non-whitelisted apps pre-tunnel.',
    description_ar:
      'يسمح بخدمة Cloudflare WARP مع بقاء حظر التطبيقات غير المصرح بها فعالاً قبل التغليف.',
    immutable: false,
    executables: [
      'C:\\Program Files\\Cloudflare\\Cloudflare WARP\\warp-svc.exe',
      'C:\\Program Files\\Cloudflare\\Cloudflare WARP\\Cloudflare WARP.exe',
    ],
    ports: [2408, 500, 1701, 4500, 443],
    active: true,
  },
  {
    id: 'guard_encrypted_dns',
    name: 'Encrypted DNS (DoH / DoT / DNSCrypt)',
    name_ar: 'نظام DNS المشفر (DoH / DoT / DNSCrypt)',
    category: 'encrypted_dns',
    description:
      'Permits DNS-over-HTTPS (443), DNS-over-TLS (853), and DNSCrypt (443/5443) resolvers for system DNS privacy.',
    description_ar: 'يسمح ببروتوكولات DNS المشفرة لحماية استعلامات الأسماء من الانقطاع.',
    immutable: false,
    executables: [
      'C:\\Windows\\System32\\svchost.exe',
      'C:\\Program Files\\Cloudflare\\Cloudflare WARP\\warp-svc.exe',
    ],
    ports: [443, 853, 5443],
    active: true,
  },
  {
    id: 'guard_netlock_self',
    name: 'NetLock Service & UI',
    name_ar: 'خدمة وواجهة NetLock',
    category: 'net_lock_internal',
    description: 'Always permits NetLock background service and IPC channels.',
    description_ar: 'يضمن استمرار عمل خدمة NetLock والاتصال الداخلي.',
    immutable: true,
    executables: [],
    ports: [],
    active: true,
  },
];

function formatCapturedShortcut(e: React.KeyboardEvent): string | null {
  const modifierCodes = new Set([
    'ControlLeft',
    'ControlRight',
    'AltLeft',
    'AltRight',
    'ShiftLeft',
    'ShiftRight',
    'MetaLeft',
    'MetaRight',
  ]);
  if (modifierCodes.has(e.code) || ['Control', 'Alt', 'Shift', 'Meta'].includes(e.key)) {
    return null;
  }

  const mods: string[] = [];
  if (e.ctrlKey) mods.push('Ctrl');
  if (e.altKey) mods.push('Alt');
  if (e.shiftKey) mods.push('Shift');
  if (e.metaKey) mods.push('Win');

  let mainKey = '';
  if (/^Key[A-Z]$/.test(e.code)) {
    mainKey = e.code.slice(3);
  } else if (/^Digit[0-9]$/.test(e.code)) {
    mainKey = e.code.slice(5);
  } else if (/^Numpad[0-9]$/.test(e.code)) {
    mainKey = e.code.slice(6);
  } else if (/^F([1-9]|1[0-2])$/.test(e.code)) {
    mainKey = e.code;
  } else if (e.code === 'Space') {
    mainKey = 'Space';
  } else if (e.code === 'Enter' || e.code === 'NumpadEnter') {
    mainKey = 'Enter';
  } else if (e.code === 'Tab') {
    mainKey = 'Tab';
  } else if (['Insert', 'Delete', 'Home', 'End', 'PageUp', 'PageDown', 'Pause'].includes(e.code)) {
    mainKey = e.code;
  } else if (e.code.startsWith('Arrow')) {
    mainKey = e.code.slice(5);
  } else if (/^[a-z0-9]$/i.test(e.key)) {
    mainKey = e.key.toUpperCase();
  }

  if (!mainKey) return null;
  const isFn = /^F([1-9]|1[0-2])$/.test(mainKey);
  if (mods.length === 0 && !isFn) return null;
  return [...mods, mainKey].join('+');
}

export const SettingsPage: React.FC = () => {
  const { t, language } = useTranslation();
  const ui = useUIStore(
    useShallow((s) => ({
      theme: s.theme,
      language: s.language,
      fontSize: s.fontSize,
      fontFamily: s.fontFamily,
      primaryColor: s.primaryColor,
      customColors: s.customColors,
      swatches: s.swatches,
      autoCheckUpdates: s.autoCheckUpdates,
      autoInstallUpdates: s.autoInstallUpdates,
      shortcuts: s.shortcuts,
      setTheme: s.setTheme,
      setLanguage: s.setLanguage,
      setFontSize: s.setFontSize,
      setFontFamily: s.setFontFamily,
      applyColorPreset: s.applyColorPreset,
      setCustomAccentHex: s.setCustomAccentHex,
      commitCustomAccentHex: s.commitCustomAccentHex,
      setElementColor: s.setElementColor,
      resetColorsToDefault: s.resetColorsToDefault,
      setAutoCheckUpdates: s.setAutoCheckUpdates,
      setAutoInstallUpdates: s.setAutoInstallUpdates,
      setShortcutsConfig: s.setShortcutsConfig,
      resetShortcutsToDefault: s.resetShortcutsToDefault,
    }))
  );
  const updater = useUpdaterStore();
  const hostStatus = useHostStatusQuery();
  const connected = hostStatus.data?.connection.connected ?? false;
  const snapshotQuery = useSnapshotQuery(connected);
  const { updateSettings } = useNetLockMutations();

  const [appVersion, setAppVersion] = useState('2.1.4');
  const [activeTab, setActiveTab] = useState<'appearance' | 'widget' | 'rules' | 'shortcuts' | 'updates'>('appearance');
  const tourOpen = useTourStore((s) => s.isOpen);
  const tourIndex = useTourStore((s) => s.currentIndex);

  useEffect(() => {
    if (!tourOpen) return;
    const step = TOUR_STEPS[tourIndex];
    if (!step || step.route !== '/settings') return;
    if (step.id === 'settings-advanced-rules') setActiveTab('rules');
    else if (step.id === 'settings-shortcuts') setActiveTab('shortcuts');
    else if (step.id === 'settings-updater') setActiveTab('updates');
  }, [tourOpen, tourIndex]);
  const [hexInput, setHexInput] = useState(ui.customColors.primaryAccent);
  const [colorSaved, setColorSaved] = useState(false);
  const [svcFeedback, setSvcFeedback] = useState<string | null>(null);
  const [svcBusy, setSvcBusy] = useState(false);
  const [fullUninstallOpen, setFullUninstallOpen] = useState(false);
  const [recordingField, setRecordingField] = useState<
    null | 'toggle_window' | 'toggle_unblock_all' | 'toggle_update_block'
  >(null);
  const [shortcutStatus, setShortcutStatus] = useState<GlobalShortcutsStatus | null>(null);
  const [widgetLocal, setWidgetLocal] = useState<{
    taskbar_widget_enabled: boolean;
    taskbar_widget_metric: WidgetMetric;
    taskbar_widget_show_total: boolean;
    taskbar_widget_offset_x: number;
    taskbar_widget_offset_y: number;
    notify_on_new_app_install: boolean;
  }>({
    taskbar_widget_enabled: false,
    taskbar_widget_metric: 'today',
    taskbar_widget_show_total: true,
    taskbar_widget_offset_x: 0,
    taskbar_widget_offset_y: 0,
    notify_on_new_app_install: true,
  });
  const appearanceSyncTimerRef = useRef<number | null>(null);
  const colorSavedTimerRef = useRef<number | null>(null);
  const latestSettingsRef = useRef(snapshotQuery.data?.settings);
  latestSettingsRef.current = snapshotQuery.data?.settings;

  const contrastReport = getPaletteContrastReport(ui.customColors);
  const guardrails = snapshotQuery.data?.guardrails ?? BASELINE_GUARDRAILS;
  const engineStatus = snapshotQuery.data?.engine_status;

  useEffect(() => {
    const s = snapshotQuery.data?.settings;
    if (!s) return;
    const rawMetric = s.taskbar_widget_metric;
    const safeMetric: WidgetMetric =
      rawMetric === 'session' || rawMetric === 'month' ? rawMetric : 'today';
    setWidgetLocal({
      taskbar_widget_enabled: s.taskbar_widget_enabled ?? false,
      taskbar_widget_metric: safeMetric,
      taskbar_widget_show_total: s.taskbar_widget_show_total ?? true,
      taskbar_widget_offset_x: s.taskbar_widget_offset_x ?? 0,
      taskbar_widget_offset_y: s.taskbar_widget_offset_y ?? 0,
      notify_on_new_app_install: s.notify_on_new_app_install ?? true,
    });
  }, [snapshotQuery.data?.settings]);

  useEffect(() => {
    let active = true;
    void fetchAppVersion()
      .then((v) => {
        if (active && v) setAppVersion(v);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  // Poll status slightly after Zustand shortcut updates so AppShell applies them once without racing.
  useEffect(() => {
    if (!isTauriRuntime()) return;
    let active = true;
    const timer = window.setTimeout(() => {
      void getGlobalShortcutsStatus()
        .then((st) => {
          if (active) setShortcutStatus(st);
        })
        .catch(() => {});
    }, 220);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [ui.shortcuts]);

  useEffect(() => {
    setHexInput(ui.customColors.primaryAccent);
  }, [ui.customColors.primaryAccent]);

  useEffect(() => {
    return () => {
      if (appearanceSyncTimerRef.current !== null) {
        window.clearTimeout(appearanceSyncTimerRef.current);
      }
      if (colorSavedTimerRef.current !== null) {
        window.clearTimeout(colorSavedTimerRef.current);
      }
    };
  }, []);

  const flashColorSaved = useCallback(() => {
    setColorSaved(true);
    if (colorSavedTimerRef.current !== null) {
      window.clearTimeout(colorSavedTimerRef.current);
    }
    colorSavedTimerRef.current = window.setTimeout(() => {
      colorSavedTimerRef.current = null;
      setColorSaved(false);
    }, 2000);
  }, []);

  const syncServiceAppearance = useCallback(
    (nextLocale: string, nextTheme: string, nextColor: string, debounceMs = 0) => {
      if (appearanceSyncTimerRef.current !== null) {
        window.clearTimeout(appearanceSyncTimerRef.current);
        appearanceSyncTimerRef.current = null;
      }
      const flush = () => {
        const currentSettings = latestSettingsRef.current;
        if (!connected || !currentSettings) return;
        updateSettings.mutate({
          ...currentSettings,
          locale: nextLocale,
          theme_mode: nextTheme,
          primary_color: nextColor,
        });
      };
      if (debounceMs > 0) {
        appearanceSyncTimerRef.current = window.setTimeout(flush, debounceMs);
      } else {
        flush();
      }
    },
    [connected, updateSettings]
  );

  const handleServiceAction = async (action: ServiceAction) => {
    setSvcBusy(true);
    setSvcFeedback(null);
    try {
      const msg = await runServiceAction(action);
      setSvcFeedback(msg);
      void hostStatus.refetch();
    } catch (err) {
      setSvcFeedback(err instanceof Error ? err.message : String(err));
    } finally {
      setSvcBusy(false);
    }
  };

  const handleToggleAutostart = async (next: boolean) => {
    try {
      const actual = await setAutostartEnabled(next, language);
      void hostStatus.refetch();
      if (connected && snapshotQuery.data?.settings) {
        updateSettings.mutate({
          ...snapshotQuery.data.settings,
          autostart_enabled: actual,
        });
      }
    } catch (err) {
      setSvcFeedback(err instanceof Error ? err.message : String(err));
    }
  };

  const handleCheckUpdates = async () => {
    updater.setChecking(true);
    updater.setLastError(null);
    try {
      const res = await checkForAppUpdate();
      updater.setLatestRelease(res);
    } catch (err) {
      updater.setLastError(err instanceof Error ? err.message : String(err));
    } finally {
      updater.setChecking(false);
    }
  };

  const handleInstallUpdate = async () => {
    const rel = updater.latestRelease;
    if (!rel?.download_url || updater.installing) return;
    updater.setInstalling(true);
    updater.setLastError(null);
    try {
      await downloadAndInstallUpdate({
        downloadUrl: rel.download_url,
        version: rel.latest_version,
        expectedSha256: rel.expected_sha256,
        assetSizeBytes: rel.asset_size_bytes,
      });
    } catch (err) {
      updater.setInstalling(false);
      updater.setLastError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleUpdateWidgetAndAlerts = (
    patch: Partial<{
      taskbar_widget_enabled: boolean;
      taskbar_widget_metric: WidgetMetric;
      taskbar_widget_show_total: boolean;
      taskbar_widget_offset_x: number;
      taskbar_widget_offset_y: number;
      notify_on_new_app_install: boolean;
    }>
  ) => {
    const next = { ...widgetLocal, ...patch };
    setWidgetLocal(next);
    const freshUi = useUIStore.getState();
    const freshTheme = isDarkTheme(freshUi.theme, freshUi.customColors.canvasBg) ? 'dark' : 'light';
    void syncTaskbarWidgetSettings({
      enabled: next.taskbar_widget_enabled,
      metric: next.taskbar_widget_metric,
      show_total: next.taskbar_widget_show_total,
      offset_x: next.taskbar_widget_offset_x,
      offset_y: next.taskbar_widget_offset_y,
      locale: freshUi.language,
      theme: freshTheme,
    }).catch(() => {});
    const currentSettings = latestSettingsRef.current;
    if (connected && currentSettings) {
      const updated: AppSettings = {
        ...currentSettings,
        taskbar_widget_enabled: next.taskbar_widget_enabled,
        taskbar_widget_metric: next.taskbar_widget_metric,
        taskbar_widget_show_total: next.taskbar_widget_show_total,
        taskbar_widget_offset_x: next.taskbar_widget_offset_x,
        taskbar_widget_offset_y: next.taskbar_widget_offset_y,
        notify_on_new_app_install: next.notify_on_new_app_install,
      };
      updateSettings.mutate(updated);
    }
  };

  const applyShortcutsChange = (nextPatch: Partial<typeof ui.shortcuts>) => {
    ui.setShortcutsConfig(nextPatch);
  };

  const fonts: SupportedFontFamily[] = [
    'Cairo',
    'Tajawal',
    'Almarai',
    'Inter',
    'Roboto',
    'Plus Jakarta Sans',
  ];

  return (
    <div className="space-y-4 min-w-0">
      <PageIntroBanner
        title={t.pageIntroSettingsTitle}
        description={t.pageIntroSettingsDesc}
        icon={SettingsIcon}
      />

      {/* Organized Settings Tabs */}
      <div className="flex flex-wrap items-center gap-1.5 rounded-2xl border border-[var(--surface-border)] bg-[var(--surface-card)] p-1.5">
        {(
          [
            { id: 'appearance', ar: 'المظهر واللغة', en: 'Appearance', icon: Palette },
            { id: 'widget', ar: 'الويدجت والتنبيهات', en: 'Widget & Alerts', icon: Gauge },
            { id: 'rules', ar: 'القواعد المتقدمة والنسخ', en: 'Rules & Backup', icon: ShieldCheck },
            { id: 'shortcuts', ar: 'الاختصارات والخدمة', en: 'Shortcuts & Service', icon: Terminal },
            { id: 'updates', ar: 'التحديثات والحماية', en: 'Updates & Guardrails', icon: Download },
          ] as const
        ).map((tab) => {
          const Icon = tab.icon;
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id)}
              className={`inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-bold transition-all ${
                active
                  ? 'bg-[var(--primary-color)] text-[var(--color-primary-foreground)] shadow-sm'
                  : 'text-[var(--muted-text)] hover:text-[var(--foreground)] hover:bg-slate-500/10'
              }`}
            >
              <Icon className="w-3.5 h-3.5 shrink-0" />
              <span>{language === 'ar' ? tab.ar : tab.en}</span>
            </button>
          );
        })}
      </div>

      {/* Appearance Studio (NetLock Theme Engine) */}
      {activeTab === 'appearance' && (
      <Card className="p-4 sm:p-5 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-start gap-3 min-w-0">
            <div className="w-10 h-10 rounded-xl bg-[var(--primary-soft)] text-[var(--primary-color)] flex items-center justify-center shrink-0">
              <Palette className="w-5 h-5" />
            </div>
            <div className="min-w-0">
              <h2 className="text-base font-bold">{t.appearanceTitle}</h2>
              <p className="text-xs text-[var(--muted-text)] mt-0.5">{t.settingsTitle}</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {colorSaved && (
              <Badge variant="success" className="gap-1">
                <Check className="w-3 h-3" />
                <span>{t.colorSavedBadge}</span>
              </Badge>
            )}
            <Badge variant="success">
              {t.contrastBadge}: {contrastReport.grade} ({contrastReport.titleRatio}:1)
            </Badge>
            <Button
              size="xs"
              variant="outline"
              onClick={() => {
                ui.resetColorsToDefault();
                const fresh = useUIStore.getState();
                setHexInput(fresh.customColors.primaryAccent);
                syncServiceAppearance(
                  fresh.language,
                  fresh.theme,
                  fresh.customColors.primaryAccent
                );
                flashColorSaved();
              }}
            >
              <RotateCcw className="w-3.5 h-3.5" />
              <span>{t.resetAppearance}</span>
            </Button>
          </div>
        </div>

        {/* Theme Mode + Language + Font Scale + Font Family */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
          <div className="space-y-1.5">
            <label className="font-bold text-[var(--muted-text)]">{t.themeModeLabel}</label>
            <div className="grid grid-cols-3 gap-1 rounded-xl border border-[var(--surface-border)] bg-slate-500/5 p-1">
              {(
                [
                  ['dark', t.themeDark],
                  ['light', t.themeLight],
                  ['custom', t.themeCustom],
                ] as Array<[SupportedTheme, string]>
              ).map(([mode, label]) => (
                <button
                  key={mode}
                  type="button"
                  onClick={() => {
                    ui.setTheme(mode);
                    const fresh = useUIStore.getState();
                    syncServiceAppearance(
                      fresh.language,
                      fresh.theme,
                      fresh.customColors.primaryAccent
                    );
                  }}
                  className={`py-1.5 rounded-lg font-bold transition-all ${
                    ui.theme === mode
                      ? 'bg-[var(--primary-color)] text-[var(--color-primary-foreground)]'
                      : 'text-[var(--muted-text)] hover:text-[var(--foreground)]'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div className="space-y-1.5">
            <label className="font-bold text-[var(--muted-text)]">{t.languageLabel}</label>
            <div className="grid grid-cols-2 gap-1 rounded-xl border border-[var(--surface-border)] bg-slate-500/5 p-1">
              {(
                [
                  ['ar', 'العربية (RTL)'],
                  ['en', 'English (LTR)'],
                ] as const
              ).map(([lang, label]) => (
                <button
                  key={lang}
                  type="button"
                  onClick={() => {
                    ui.setLanguage(lang);
                    const fresh = useUIStore.getState();
                    syncServiceAppearance(
                      fresh.language,
                      fresh.theme,
                      fresh.customColors.primaryAccent
                    );
                  }}
                  className={`py-1.5 rounded-lg font-bold transition-all ${
                    ui.language === lang
                      ? 'bg-[var(--primary-color)] text-[var(--color-primary-foreground)]'
                      : 'text-[var(--muted-text)] hover:text-[var(--foreground)]'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div className="space-y-1.5">
            <label className="font-bold text-[var(--muted-text)]">
              {t.fontSizeLabel} ({ui.fontSize}px)
            </label>
            <input
              dir="ltr"
              type="range"
              min={13}
              max={18}
              step={1}
              value={ui.fontSize}
              onChange={(e) => ui.setFontSize(Number(e.target.value))}
              className="w-full mt-2 accent-[var(--primary-color)]"
            />
          </div>

          <div className="space-y-1.5">
            <label className="font-bold text-[var(--muted-text)]">{t.fontFamilyLabel}</label>
            <select
              value={ui.fontFamily}
              onChange={(e) => ui.setFontFamily(e.target.value as SupportedFontFamily)}
              className="w-full h-10 rounded-xl border border-[var(--surface-border)] bg-[var(--surface-card)] px-3 text-xs font-semibold"
            >
              {fonts.map((f) => (
                <option key={f} value={f}>
                  {f}
                </option>
              ))}
            </select>
          </div>
        </div>

        {/* 6 Theme Presets */}
        <div className="space-y-2">
          <label className="block text-xs font-bold text-[var(--muted-text)]">
            {t.primaryAccentLabel}
          </label>
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2">
            {THEME_PRESETS.map((preset) => {
              const active = ui.primaryColor === preset.id;
              return (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => {
                    ui.applyColorPreset(preset.id);
                    const fresh = useUIStore.getState();
                    setHexInput(fresh.customColors.primaryAccent);
                    syncServiceAppearance(
                      fresh.language,
                      fresh.theme,
                      fresh.customColors.primaryAccent
                    );
                  }}
                  className={`flex items-center gap-2 rounded-xl border p-2.5 text-xs font-bold transition-all ${
                    active
                      ? 'border-[var(--primary-color)] bg-[var(--primary-soft)]'
                      : 'border-[var(--surface-border)] hover:bg-slate-500/5'
                  }`}
                >
                  <span
                    className="w-4 h-4 rounded-full shrink-0 border border-white/25"
                    style={{ backgroundColor: preset.accent }}
                  />
                  <span className="truncate">
                    {language === 'ar' ? preset.nameAr : preset.nameEn}
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        {/* Custom Hex Picker + Surface Fine-Tuning */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-2 border-t border-[var(--surface-border)]">
          <div className="space-y-2">
            <label className="block text-xs font-bold text-[var(--muted-text)]">
              {t.customHexLabel}
            </label>
            <div className="flex items-center gap-2">
              <ColorPickerPopover
                color={ui.customColors.primaryAccent}
                cssVarPreview="--primary-color"
                swatches={ui.swatches}
                label={t.customHexLabel}
                onChangeComplete={(val) => {
                  setHexInput(val);
                  ui.commitCustomAccentHex(val);
                  const fresh = useUIStore.getState();
                  syncServiceAppearance(fresh.language, fresh.theme, val);
                  flashColorSaved();
                }}
              />
              <Input
                dir="ltr"
                value={hexInput}
                onChange={(e) => {
                  const val = e.target.value;
                  setHexInput(val);
                  if (/^#?[0-9A-F]{6}$/i.test(val.trim())) {
                    const normalized = val.trim().startsWith('#')
                      ? val.trim().toUpperCase()
                      : `#${val.trim().toUpperCase()}`;
                    ui.setCustomAccentHex(normalized);
                    syncServiceAppearance(ui.language, ui.theme, normalized, 300);
                    flashColorSaved();
                  }
                }}
                placeholder="#0EA5E9"
              />
            </div>
            <div className="flex flex-wrap gap-1.5 pt-1">
              {ui.swatches.map((hex) => (
                <button
                  key={hex}
                  type="button"
                  title={hex}
                  onClick={() => {
                    setHexInput(hex);
                    ui.setCustomAccentHex(hex);
                    syncServiceAppearance(ui.language, ui.theme, hex);
                    flashColorSaved();
                  }}
                  className={`w-6 h-6 rounded-full border transition-transform hover:scale-110 ${
                    hex.toUpperCase() === ui.customColors.primaryAccent.toUpperCase()
                      ? 'border-white ring-2 ring-[var(--primary-color)]'
                      : 'border-white/20'
                  }`}
                  style={{ backgroundColor: hex }}
                />
              ))}
            </div>
          </div>

          <div className="space-y-2">
            <label className="block text-xs font-bold text-[var(--muted-text)]">
              {t.surfaceColorsLabel}
            </label>
            <div className="grid grid-cols-3 gap-2 text-xs">
              {(
                [
                  ['canvasBg', t.canvasBgLabel, '--background'],
                  ['cardBg', t.cardBgLabel, '--surface-card'],
                  ['cardBorder', t.cardBorderLabel, '--surface-border'],
                ] as const
              ).map(([field, label, cssVar]) => (
                <div
                  key={field}
                  className="flex flex-col items-center gap-1.5 rounded-xl border border-[var(--surface-border)] p-2.5 hover:bg-slate-500/5"
                >
                  <ColorPickerPopover
                    color={ui.customColors[field]}
                    cssVarPreview={cssVar}
                    label={label}
                    triggerSize="sm"
                    onChangeComplete={(hex) => {
                      ui.setElementColor(field, hex);
                      const fresh = useUIStore.getState();
                      syncServiceAppearance(
                        fresh.language,
                        fresh.theme,
                        fresh.customColors.primaryAccent
                      );
                      flashColorSaved();
                    }}
                  />
                  <span className="text-[11px] font-semibold text-center truncate w-full">
                    {label}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </Card>
      )}

      {/* Taskbar Speed Monitor Widget & New-App Alerts */}
      {activeTab === 'widget' && (<>
      <Card className="p-4 sm:p-5 space-y-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-2.5 min-w-0">
            <div className="w-9 h-9 rounded-xl bg-[var(--primary-soft)] text-[var(--primary-color)] flex items-center justify-center shrink-0">
              <Gauge className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <h3 className="text-sm font-bold">{t.taskbarWidgetTitle}</h3>
              <p className="text-[11px] text-[var(--muted-text)] mt-0.5 leading-relaxed">
                {t.taskbarWidgetDesc}
              </p>
            </div>
          </div>

          <Button
            size="xs"
            variant="outline"
            disabled={!widgetLocal.taskbar_widget_enabled}
            onClick={() =>
              handleUpdateWidgetAndAlerts({
                taskbar_widget_offset_x: 0,
                taskbar_widget_offset_y: 0,
              })
            }
          >
            <RotateCcw className="w-3 h-3" />
            <span>{t.taskbarWidgetOffsetResetBtn}</span>
          </Button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 text-xs">
          <div className="flex items-center justify-between gap-3 rounded-xl border border-[var(--surface-border)] p-3">
            <span className="font-semibold">{t.taskbarWidgetEnabledLabel}</span>
            <Switch
              checked={widgetLocal.taskbar_widget_enabled}
              onChange={(next) =>
                handleUpdateWidgetAndAlerts({ taskbar_widget_enabled: next })
              }
            />
          </div>

          <div className="flex items-center justify-between gap-3 rounded-xl border border-[var(--surface-border)] p-3">
            <span className="font-semibold">{t.taskbarWidgetShowTotalLabel}</span>
            <Switch
              checked={widgetLocal.taskbar_widget_show_total}
              disabled={!widgetLocal.taskbar_widget_enabled}
              onChange={(next) =>
                handleUpdateWidgetAndAlerts({ taskbar_widget_show_total: next })
              }
            />
          </div>
        </div>

        <div className="space-y-1.5 text-xs">
          <label className="block font-bold text-[var(--muted-text)]">
            {t.taskbarWidgetMetricLabel}
          </label>
          <div className="grid grid-cols-3 gap-1.5 rounded-xl border border-[var(--surface-border)] bg-slate-500/5 p-1 max-w-md">
            {(
              [
                ['today', t.taskbarWidgetMetricToday],
                ['session', t.taskbarWidgetMetricSession],
                ['month', t.taskbarWidgetMetricMonth],
              ] as Array<[WidgetMetric, string]>
            ).map(([metric, label]) => (
              <button
                key={metric}
                type="button"
                disabled={!widgetLocal.taskbar_widget_enabled || !widgetLocal.taskbar_widget_show_total}
                onClick={() => handleUpdateWidgetAndAlerts({ taskbar_widget_metric: metric })}
                className={`py-1.5 rounded-lg text-xs font-bold transition-all disabled:opacity-50 ${
                  widgetLocal.taskbar_widget_metric === metric
                    ? 'bg-[var(--primary-color)] text-[var(--color-primary-foreground)]'
                    : 'text-[var(--muted-text)] hover:text-[var(--foreground)]'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
          <p className="text-[11px] text-[var(--muted-text)]">{t.taskbarWidgetHint}</p>
        </div>

        {/* Network profile selector for taskbar widget total */}
        {snapshotQuery.data?.settings && (
          <div className="space-y-1.5 text-xs">
            <label className="inline-flex items-center gap-1.5 font-bold text-[var(--muted-text)]">
              <span>{t.taskbarWidgetProfileLabel}</span>
              <FeatureTooltip text={t.taskbarWidgetProfileHint} />
            </label>
            <select
              aria-label={t.taskbarWidgetProfileLabel}
              disabled={!widgetLocal.taskbar_widget_enabled || !widgetLocal.taskbar_widget_show_total}
              className="w-full max-w-md rounded-xl border border-[var(--surface-border)] bg-[var(--surface-card)] px-3 py-2 text-xs font-semibold disabled:opacity-50"
              value={snapshotQuery.data.settings.taskbar_widget_network_profile_id ?? 'all'}
              onChange={(e) =>
                updateSettings.mutate({
                  ...snapshotQuery.data!.settings,
                  taskbar_widget_network_profile_id: e.target.value,
                })
              }
            >
              <option value="all">{t.taskbarWidgetProfileAll}</option>
              <option value="auto">{t.taskbarWidgetProfileAuto}</option>
              {(snapshotQuery.data?.network_profiles ?? []).map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </div>
        )}

        {/* Phase 1 & 3: Taskbar Widget Formatting & Safe User-Mode CPU/RAM */}
        {snapshotQuery.data?.settings && (
          <div className="pt-2 border-t border-[var(--surface-border)] grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5 text-xs">
            <label className="flex items-center justify-between gap-2 rounded-xl border border-[var(--surface-border)] bg-slate-500/5 px-3 py-2">
              <span className="inline-flex items-center gap-1.5 font-semibold">
                {language === 'ar' ? 'وحدة السرعة' : 'Speed Unit'}
                <FeatureTooltip
                  text={
                    language === 'ar'
                      ? 'بدّل بين البايت/ثانية (KB/s مثل مدير المهام) أو البت/ثانية (Kb/s مثل سرعة شركات الإنترنت).'
                      : 'Switch between bytes/s (KB/s) and bits/s (Kb/s, ISP speed convention).'
                  }
                />
              </span>
              <select
                className="rounded-lg border border-[var(--surface-border)] bg-[var(--surface-card)] px-2 py-1 text-xs"
                value={snapshotQuery.data.settings.taskbar_widget_speed_unit ?? 'bytes'}
                onChange={(e) =>
                  updateSettings.mutate({
                    ...snapshotQuery.data!.settings,
                    taskbar_widget_speed_unit: e.target.value as 'bytes' | 'bits',
                  })
                }
              >
                <option value="bytes">KB/s (Bytes)</option>
                <option value="bits">Kb/s (Bits)</option>
              </select>
            </label>
            <label className="flex items-center justify-between gap-2 rounded-xl border border-[var(--surface-border)] bg-slate-500/5 px-3 py-2">
              <span className="inline-flex items-center gap-1.5 font-semibold">
                {language === 'ar' ? 'تثبيت الوحدة' : 'Unit Scale'}
                <FeatureTooltip
                  text={
                    language === 'ar'
                      ? 'يختار الوحدة تلقائياً أو يثبّتها دائماً على KB أو MB لتسهيل المقارنة السريعة.'
                      : 'Auto-scales speed units or locks the display to KB or MB.'
                  }
                />
              </span>
              <select
                className="rounded-lg border border-[var(--surface-border)] bg-[var(--surface-card)] px-2 py-1 text-xs"
                value={snapshotQuery.data.settings.taskbar_widget_unit_mode ?? 'auto'}
                onChange={(e) =>
                  updateSettings.mutate({
                    ...snapshotQuery.data!.settings,
                    taskbar_widget_unit_mode: e.target.value as 'auto' | 'kb' | 'mb',
                  })
                }
              >
                <option value="auto">{language === 'ar' ? 'تلقائي' : 'Auto'}</option>
                <option value="kb">KB / Kb</option>
                <option value="mb">MB / Mb</option>
              </select>
            </label>
            <label className="flex items-center justify-between gap-2 rounded-xl border border-[var(--surface-border)] bg-slate-500/5 px-3 py-2">
              <span className="inline-flex items-center gap-1.5 font-semibold">
                {language === 'ar' ? 'التخطيط' : 'Layout'}
                <FeatureTooltip
                  text={
                    language === 'ar'
                      ? 'اختر ترتيب مؤشر شريط المهام أفقياً أو عمودياً حسب عرض ومساحة الشريط.'
                      : 'Switch widget layout orientation between horizontal and vertical.'
                  }
                />
              </span>
              <select
                className="rounded-lg border border-[var(--surface-border)] bg-[var(--surface-card)] px-2 py-1 text-xs"
                value={snapshotQuery.data.settings.taskbar_widget_layout ?? 'horizontal'}
                onChange={(e) =>
                  updateSettings.mutate({
                    ...snapshotQuery.data!.settings,
                    taskbar_widget_layout: e.target.value as 'horizontal' | 'vertical',
                  })
                }
              >
                <option value="horizontal">{language === 'ar' ? 'أفقي' : 'Horizontal'}</option>
                <option value="vertical">{language === 'ar' ? 'عمودي' : 'Vertical'}</option>
              </select>
            </label>
            <div className="flex items-center justify-between gap-2 rounded-xl border border-[var(--surface-border)] bg-slate-500/5 px-3 py-2">
              <span className="inline-flex items-center gap-1.5 font-semibold">
                {language === 'ar' ? 'عرض رقم ثابت' : 'Fixed Width'}
                <FeatureTooltip
                  text={
                    language === 'ar'
                      ? 'يمنع اهتزاز وتغيّر عرض المؤشر عندما تتبدّل الأرقام بسرعة كل ثانية.'
                      : 'Pads speed digits to keep the widget width stable without jitter.'
                  }
                />
              </span>
              <Switch
                checked={snapshotQuery.data.settings.taskbar_widget_fixed_width ?? true}
                activeColor="var(--primary-color)"
                onChange={(next) =>
                  updateSettings.mutate({
                    ...snapshotQuery.data!.settings,
                    taskbar_widget_fixed_width: next,
                  })
                }
              />
            </div>
            <div className="flex items-center justify-between gap-2 rounded-xl border border-[var(--surface-border)] bg-slate-500/5 px-3 py-2">
              <span className="inline-flex items-center gap-1.5 font-semibold">
                {language === 'ar' ? 'إظهار المعالج (CPU%)' : 'Show CPU %'}
                <FeatureTooltip
                  text={
                    language === 'ar'
                      ? 'يعرض نسبة استخدام المعالج عبر واجهة ويندوز الآمنة (User-Mode) بدون تعريفات نواة.'
                      : 'Shows total CPU usage via safe Windows User-Mode APIs (no WinRing0 driver).'
                  }
                />
              </span>
              <Switch
                checked={snapshotQuery.data.settings.taskbar_widget_show_cpu ?? false}
                activeColor="var(--primary-color)"
                onChange={(next) =>
                  updateSettings.mutate({
                    ...snapshotQuery.data!.settings,
                    taskbar_widget_show_cpu: next,
                  })
                }
              />
            </div>
            <div className="flex items-center justify-between gap-2 rounded-xl border border-[var(--surface-border)] bg-slate-500/5 px-3 py-2">
              <span className="inline-flex items-center gap-1.5 font-semibold">
                {language === 'ar' ? 'إظهار الذاكرة (RAM%)' : 'Show RAM %'}
                <FeatureTooltip
                  text={
                    language === 'ar'
                      ? 'يعرض نسبة استخدام الذاكرة العشوائية (RAM) بأمان تام وخفّة عالية.'
                      : 'Shows current memory load percentage safely via GlobalMemoryStatusEx.'
                  }
                />
              </span>
              <Switch
                checked={snapshotQuery.data.settings.taskbar_widget_show_ram ?? false}
                activeColor="var(--primary-color)"
                onChange={(next) =>
                  updateSettings.mutate({
                    ...snapshotQuery.data!.settings,
                    taskbar_widget_show_ram: next,
                  })
                }
              />
            </div>
            <div className="flex items-center justify-between gap-2 rounded-xl border border-[var(--surface-border)] bg-slate-500/5 px-3 py-2">
              <span className="inline-flex items-center gap-1.5 font-semibold">
                {language === 'ar' ? 'شريط بياني مصغّر' : 'Mini Sparkline'}
                <FeatureTooltip
                  text={
                    language === 'ar'
                      ? 'يرسم شريط نشاط أخضر رفيع أسفل الويدجت يوضّح كثافة التنزيل مقارنة بالرفع.'
                      : 'Draws a compact activity bar inside the widget reflecting live download load.'
                  }
                />
              </span>
              <Switch
                checked={snapshotQuery.data.settings.taskbar_widget_show_sparkline ?? false}
                activeColor="var(--primary-color)"
                onChange={(next) =>
                  updateSettings.mutate({
                    ...snapshotQuery.data!.settings,
                    taskbar_widget_show_sparkline: next,
                  })
                }
              />
            </div>
            <div className="flex items-center justify-between gap-2 rounded-xl border border-[var(--surface-border)] bg-slate-500/5 px-3 py-2">
              <span className="inline-flex items-center gap-1.5 font-semibold">
                {language === 'ar' ? 'دعم الشاشات المتعددة' : 'Multi-Monitor'}
                <FeatureTooltip
                  text={
                    language === 'ar'
                      ? 'يتابع شريط المهام الثانوي (Shell_SecondaryTrayWnd) عند عدم توفر الشريط الرئيسي.'
                      : 'Falls back to secondary monitor taskbars when needed.'
                  }
                />
              </span>
              <Switch
                checked={snapshotQuery.data.settings.taskbar_widget_multi_monitor ?? false}
                activeColor="var(--primary-color)"
                onChange={(next) =>
                  updateSettings.mutate({
                    ...snapshotQuery.data!.settings,
                    taskbar_widget_multi_monitor: next,
                  })
                }
              />
            </div>
            <div className="flex items-center justify-between gap-2 rounded-xl border border-[var(--surface-border)] bg-slate-500/5 px-3 py-2">
              <span className="inline-flex items-center gap-1.5 font-semibold">
                {language === 'ar' ? 'نافذة عائمة' : 'Floating Mode'}
                <FeatureTooltip
                  text={
                    language === 'ar'
                      ? 'يبقي المؤشر ظاهراً فوق سطح المكتب حتى عند إخفاء شريط المهام أو تشغيل تطبيق ملء الشاشة.'
                      : 'Keeps the widget visible even when the taskbar auto-hides or in fullscreen.'
                  }
                />
              </span>
              <Switch
                checked={snapshotQuery.data.settings.taskbar_widget_floating_mode ?? false}
                activeColor="var(--primary-color)"
                onChange={(next) =>
                  updateSettings.mutate({
                    ...snapshotQuery.data!.settings,
                    taskbar_widget_floating_mode: next,
                  })
                }
              />
            </div>
            <div className="flex items-center justify-between gap-2 rounded-xl border border-[var(--surface-border)] bg-slate-500/5 px-3 py-2">
              <span className="inline-flex items-center gap-1.5 font-semibold">
                {language === 'ar' ? 'نقر شفاف (Click-Through)' : 'Click-Through'}
                <FeatureTooltip
                  text={
                    language === 'ar'
                      ? 'يمرّر نقرات الماوس مباشرة من خلال المؤشر حتى لا يعيقك أثناء العمل أو الألعاب.'
                      : 'Passes mouse clicks straight through the widget (WS_EX_TRANSPARENT).'
                  }
                />
              </span>
              <Switch
                checked={snapshotQuery.data.settings.taskbar_widget_click_through ?? false}
                activeColor="var(--primary-color)"
                onChange={(next) =>
                  updateSettings.mutate({
                    ...snapshotQuery.data!.settings,
                    taskbar_widget_click_through: next,
                  })
                }
              />
            </div>
            <div className="flex items-center justify-between gap-2 rounded-xl border border-[var(--surface-border)] bg-slate-500/5 px-3 py-2">
              <span className="inline-flex items-center gap-1.5 font-semibold">
                {language === 'ar' ? 'إخفاء عند انقطاع الإنترنت' : 'Auto-hide when offline'}
                <FeatureTooltip
                  text={
                    language === 'ar'
                      ? 'يُخفي مؤشر شريط المهام تلقائياً عند فصل Wi-Fi/Ethernet (مع تجاهل محولات VMware وHyper-V الوهمية)، أو عطّله لإبقائه ظاهراً دائماً.'
                      : 'Automatically hides the taskbar widget when Wi-Fi/Ethernet are disconnected (ignoring virtual VMware/Hyper-V adapters). Disable to keep it always visible.'
                  }
                />
              </span>
              <Switch
                checked={snapshotQuery.data.settings.taskbar_widget_auto_hide_offline ?? true}
                activeColor="var(--primary-color)"
                onChange={(next) =>
                  updateSettings.mutate({
                    ...snapshotQuery.data!.settings,
                    taskbar_widget_auto_hide_offline: next,
                  })
                }
              />
            </div>
          </div>
        )}

        <div className="pt-2 border-t border-[var(--surface-border)] flex flex-wrap items-center justify-between gap-3 rounded-xl text-xs">
          <div className="flex items-start gap-2.5 min-w-0 flex-1">
            <div className="w-8 h-8 rounded-xl bg-emerald-500/15 text-emerald-500 flex items-center justify-center shrink-0">
              <PackagePlus className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <p className="font-bold">{t.newInstallNotifyLabel}</p>
              <p className="text-[11px] text-[var(--muted-text)] mt-0.5 leading-relaxed">
                {t.newInstallNotifyDesc}
              </p>
            </div>
          </div>
          <Switch
            checked={widgetLocal.notify_on_new_app_install}
            activeColor="#10B981"
            onChange={(next) =>
              handleUpdateWidgetAndAlerts({ notify_on_new_app_install: next })
            }
          />
        </div>
      </Card>

      {/* Windows Integration & Toast Previews */}
      <Card className="p-4 sm:p-5 space-y-3">
        <div className="flex items-center gap-2">
          <BellRing className="w-4 h-4 text-[var(--primary-color)]" />
          <h3 className="text-sm font-bold">{t.windowsIntegrationTitle}</h3>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[var(--surface-border)] p-3 text-xs">
          <span className="font-semibold">{t.autostartLabel}</span>
          <Switch
            checked={hostStatus.data?.autostart_enabled ?? false}
            onChange={(next) => void handleToggleAutostart(next)}
          />
        </div>

        <div className="flex flex-wrap gap-2">
          <Button
            size="sm"
            variant="outline"
            onClick={() =>
              void previewAlertPopup('ask').catch((err) =>
                setSvcFeedback(err instanceof Error ? err.message : String(err))
              )
            }
          >
            <BellRing className="w-3.5 h-3.5" />
            <span>{t.testAskPopupBtn}</span>
          </Button>
          <Button
            size="sm"
            variant="outline"
            onClick={() =>
              void previewAlertPopup('quota').catch((err) =>
                setSvcFeedback(err instanceof Error ? err.message : String(err))
              )
            }
          >
            <BellRing className="w-3.5 h-3.5" />
            <span>{t.testQuotaPopupBtn}</span>
          </Button>
        </div>
      </Card>
      </>)}

      {/* Global Keyboard Shortcuts */}
      {activeTab === 'shortcuts' && (
      <Card data-tour="settings-shortcuts" className="p-4 sm:p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-start gap-2.5 min-w-0">
            <div className="w-9 h-9 rounded-xl bg-[var(--primary-soft)] text-[var(--primary-color)] flex items-center justify-center shrink-0">
              <Keyboard className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <h3 className="text-sm font-bold">{t.shortcutsTitle}</h3>
              <p className="text-[11px] text-[var(--muted-text)] mt-0.5">{t.shortcutsSubtitle}</p>
            </div>
          </div>
          <Button
            size="xs"
            variant="outline"
            onClick={() => {
              ui.resetShortcutsToDefault();
            }}
          >
            <RotateCcw className="w-3 h-3" />
            <span>{t.shortcutResetBtn}</span>
          </Button>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[var(--surface-border)] p-3 text-xs">
          <span className="font-semibold">{t.shortcutsEnabledLabel}</span>
          <Switch
            checked={ui.shortcuts.enabled}
            onChange={(next) => applyShortcutsChange({ enabled: next })}
          />
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5 text-xs">
          {(
            [
              ['toggle_window', t.shortcutOpenWindowLabel, shortcutStatus?.toggle_window],
              [
                'toggle_unblock_all',
                t.shortcutToggleUnblockAllLabel,
                shortcutStatus?.toggle_unblock_all,
              ],
              [
                'toggle_update_block',
                t.shortcutToggleUpdateBlockLabel,
                shortcutStatus?.toggle_update_block,
              ],
            ] as Array<
              [
                'toggle_window' | 'toggle_unblock_all' | 'toggle_update_block',
                string,
                ShortcutBindState | undefined,
              ]
            >
          ).map(([field, label, bind]) => {
            const val = ui.shortcuts[field];
            const isRecording = recordingField === field;
            return (
              <div
                key={field}
                className="rounded-xl border border-[var(--surface-border)] p-3 space-y-2 flex flex-col justify-between min-w-0"
              >
                <div className="flex items-start justify-between gap-2">
                  <span className="font-semibold leading-snug">{label}</span>
                  {val && (
                    <Badge
                      variant={
                        !ui.shortcuts.enabled
                          ? 'neutral'
                          : bind?.error
                            ? 'danger'
                            : bind?.active
                              ? 'success'
                              : 'neutral'
                      }
                      className="shrink-0 text-[10px]"
                    >
                      {bind?.error
                        ? t.shortcutConflictLabel
                        : bind?.active
                          ? t.shortcutActiveLabel
                          : t.statusOff}
                    </Badge>
                  )}
                </div>

                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    disabled={!ui.shortcuts.enabled}
                    onClick={() => setRecordingField(isRecording ? null : field)}
                    onBlur={() => setRecordingField((curr) => (curr === field ? null : curr))}
                    onKeyDown={(e) => {
                      if (!isRecording) return;
                      e.preventDefault();
                      e.stopPropagation();
                      if (e.key === 'Escape') {
                        setRecordingField(null);
                        return;
                      }
                      const formatted = formatCapturedShortcut(e);
                      if (formatted) {
                        setRecordingField(null);
                        applyShortcutsChange({ [field]: formatted });
                      }
                    }}
                    className={`flex-1 h-9 rounded-xl border px-2.5 font-mono text-xs font-bold transition-all text-center ${
                      isRecording
                        ? 'border-[var(--primary-color)] bg-[var(--primary-soft)] text-[var(--primary-color)] ring-2 ring-[var(--primary-color)]/30'
                        : 'border-[var(--surface-border)] bg-slate-500/5 text-[var(--foreground)] hover:border-[var(--primary-color)]/50'
                    } disabled:opacity-50`}
                  >
                    {isRecording ? t.shortcutPressKeysHint : val || '—'}
                  </button>
                  {val && (
                    <button
                      type="button"
                      aria-label={t.shortcutClearLabel}
                      title={t.shortcutClearLabel}
                      onClick={() => applyShortcutsChange({ [field]: '' })}
                      className="w-8 h-9 rounded-xl border border-[var(--surface-border)] flex items-center justify-center text-[var(--muted-text)] hover:text-rose-500 transition-colors shrink-0"
                    >
                      <X className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>

                {bind?.error && (
                  <p dir="ltr" className="text-[10px] font-mono text-rose-500 break-all">
                    {bind.error}
                  </p>
                )}
              </div>
            );
          })}
        </div>
      </Card>
      )}

      {/* Brand Lockup About Card */}
      {activeTab === 'updates' && (
        <Card className="p-4 sm:p-5 flex flex-wrap items-center justify-between gap-3">
          <NetLockLogo variant="horizontal" size={42} />
          <div className="flex items-center gap-2">
            <Badge variant="primary">v{appVersion}</Badge>
            <Badge variant={connected ? 'success' : 'warning'}>
              {connected ? t.serviceConnectedBadge : t.serviceOfflineBadge}
            </Badge>
          </div>
        </Card>
      )}

      {/* Direct GitHub Auto-Updater */}
      {activeTab === 'updates' && (
      <Card data-tour="settings-updater" className="p-4 sm:p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-start gap-2.5 min-w-0">
            <div className="w-9 h-9 rounded-xl bg-[var(--primary-soft)] text-[var(--primary-color)] flex items-center justify-center shrink-0">
              <Download className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <h3 className="text-sm font-bold">{t.updaterTitle}</h3>
              <p className="text-[11px] text-[var(--muted-text)] mt-0.5">{t.updaterSubtitle}</p>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {updater.latestRelease && (
              <Badge variant={updater.latestRelease.update_available ? 'warning' : 'success'}>
                {updater.latestRelease.update_available
                  ? `${t.updateAvailableBadge}: v${updater.latestRelease.latest_version}`
                  : `${t.upToDateBadge} (v${appVersion})`}
              </Badge>
            )}
            <Button
              size="sm"
              variant="outline"
              disabled={updater.checking || updater.installing}
              onClick={() => void handleCheckUpdates()}
            >
              <RefreshCw className={`w-3.5 h-3.5 ${updater.checking ? 'animate-spin' : ''}`} />
              <span>{updater.checking ? t.checkingUpdatesBtn : t.checkUpdatesBtn}</span>
            </Button>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 text-xs">
          <div className="flex items-center justify-between gap-3 rounded-xl border border-[var(--surface-border)] p-3">
            <span className="font-semibold">{t.autoCheckUpdatesLabel}</span>
            <Switch
              checked={ui.autoCheckUpdates}
              onChange={(next) => ui.setAutoCheckUpdates(next)}
            />
          </div>
          <div className="flex items-center justify-between gap-3 rounded-xl border border-[var(--surface-border)] p-3">
            <span className="font-semibold">{t.autoInstallUpdatesLabel}</span>
            <Switch
              checked={ui.autoInstallUpdates}
              onChange={(next) => ui.setAutoInstallUpdates(next)}
            />
          </div>
        </div>

        {updater.latestRelease?.update_available && (
          <div className="rounded-xl border border-[var(--primary-color)]/35 bg-[var(--primary-soft)]/35 p-3.5 space-y-2.5 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="min-w-0">
                <p className="font-black text-[var(--foreground)]">
                  {updater.latestRelease.release_title || `v${updater.latestRelease.latest_version}`}
                </p>
                {updater.latestRelease.asset_size_bytes && (
                  <p dir="ltr" className="text-[11px] font-mono text-[var(--muted-text)] mt-0.5">
                    {updater.latestRelease.asset_name} •{' '}
                    {formatBytes(updater.latestRelease.asset_size_bytes)}
                  </p>
                )}
              </div>
              {updater.latestRelease.download_url && (
                <Button
                  size="sm"
                  variant="primary"
                  disabled={updater.installing}
                  onClick={() => void handleInstallUpdate()}
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>{t.installUpdateNowBtn}</span>
                </Button>
              )}
            </div>

            {updater.latestRelease.release_notes && (
              <div className="rounded-lg border border-[var(--surface-border)] bg-[var(--surface-card)]/70 p-2.5 text-[11px] text-[var(--muted-text)] whitespace-pre-wrap max-h-36 overflow-y-auto">
                {updater.latestRelease.release_notes}
              </div>
            )}

            {updater.progress && updater.installing && (
              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-[11px] font-semibold">
                  <span>
                    {updater.progress.stage === 'verifying'
                      ? t.verifyingUpdateLabel
                      : updater.progress.stage === 'launching'
                        ? t.launchingUpdateLabel
                        : t.downloadingUpdateLabel}
                  </span>
                  <span dir="ltr" className="font-mono">
                    {updater.progress.percent}%
                  </span>
                </div>
                <div className="h-2 rounded-full bg-slate-500/20 overflow-hidden">
                  <div
                    className="h-full rounded-full bg-[var(--primary-color)] transition-all duration-150"
                    style={{ width: `${updater.progress.percent}%` }}
                  />
                </div>
              </div>
            )}
          </div>
        )}

        {updater.lastError && (
          <p dir="ltr" className="text-xs font-mono text-rose-500 break-all">
            {updater.lastError}
          </p>
        )}
      </Card>
      )}

      {/* Engine & Windows Service Diagnostics */}
      {activeTab === 'shortcuts' && (
      <Card className="p-4 sm:p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Wrench className="w-4 h-4 text-[var(--primary-color)]" />
            <h3 className="text-sm font-bold">{t.serviceDiagnosticsTitle}</h3>
          </div>
          <Badge variant={connected ? 'success' : 'warning'}>
            {connected ? t.serviceConnectedBadge : t.serviceOfflineBadge}
          </Badge>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2 text-xs">
          {[
            [
              t.wfpEngineLabel,
              engineStatus?.wfp_active
                ? `${t.statusActive} (${engineStatus.wfp_filter_count})`
                : t.statusStandby,
            ],
            [t.etwMonitorLabel, engineStatus?.etw_active ? t.statusActive : t.statusStandby],
            [
              t.windivertLabel,
              engineStatus?.windivert_status.state === 'active'
                ? `${t.statusActive} (${engineStatus.windivert_status.shaped_apps})`
                : engineStatus?.windivert_status.state === 'unavailable'
                  ? t.statusFallback
                  : t.statusStandby,
            ],
            [t.elevatedLabel, hostStatus.data?.diagnostics.elevated ? t.statusYes : t.statusUser],
            [
              t.serviceInstalledLabel,
              hostStatus.data?.diagnostics.service_installed ? t.statusYes : t.statusNo,
            ],
            [
              t.serviceRunningLabel,
              hostStatus.data?.diagnostics.service_running ? t.statusRunning : t.statusStopped,
            ],
          ].map(([label, val]) => (
            <div
              key={label}
              className="rounded-xl border border-[var(--surface-border)] bg-slate-500/5 p-2.5 min-w-0"
            >
              <p className="text-[11px] text-[var(--muted-text)] truncate">{label}</p>
              <p className="font-bold mt-0.5 truncate">{val}</p>
            </div>
          ))}
        </div>

        {(svcFeedback || updateSettings.error) && (
          <p dir="ltr" className="text-xs font-mono text-[var(--primary-color)] break-all">
            {updateSettings.error
              ? updateSettings.error instanceof Error
                ? updateSettings.error.message
                : String(updateSettings.error)
              : svcFeedback}
          </p>
        )}

        <div className="flex flex-wrap gap-2">
          <Button
            size="sm"
            variant="primary"
            disabled={svcBusy}
            onClick={() => void handleServiceAction('install_and_start')}
          >
            <Play className="w-3.5 h-3.5" />
            <span>{t.serviceInstallStart}</span>
          </Button>
          <Button
            size="sm"
            variant="outline"
            disabled={svcBusy}
            onClick={() => void handleServiceAction('start')}
          >
            <Play className="w-3.5 h-3.5" />
            <span>{t.serviceStart}</span>
          </Button>
          <Button
            size="sm"
            variant="outline"
            disabled={svcBusy}
            onClick={() => void handleServiceAction('console_dev')}
          >
            <Terminal className="w-3.5 h-3.5" />
            <span>{t.serviceConsoleDev}</span>
          </Button>
          <Button
            size="sm"
            variant="ghost"
            disabled={svcBusy}
            onClick={() => void handleServiceAction('uninstall')}
          >
            <Trash2 className="w-3.5 h-3.5 text-rose-500" />
            <span className="text-rose-500">{t.serviceUninstall}</span>
          </Button>
          <Button
            size="sm"
            variant="outline"
            disabled={svcBusy}
            onClick={() => setFullUninstallOpen(true)}
            className="border-rose-500/40 text-rose-500 hover:bg-rose-500/10"
          >
            <Trash2 className="w-3.5 h-3.5" />
            <span>{t.fullUninstallBtn}</span>
          </Button>
        </div>
      </Card>
      )}

      <ConfirmModal
        open={fullUninstallOpen}
        title={t.fullUninstallTitle}
        description={t.fullUninstallDesc}
        confirmLabel={t.fullUninstallConfirm}
        cancelLabel={t.cancel}
        variant="danger"
        busy={svcBusy}
        onCancel={() => setFullUninstallOpen(false)}
        onConfirm={() => {
          void handleServiceAction('full_uninstall_app').finally(() =>
            setFullUninstallOpen(false)
          );
        }}
      />

      {activeTab === 'rules' && (
        <AdvancedRulesSection
          connected={connected}
          settings={snapshotQuery.data?.settings}
          onUpdateSettings={(next) => {
            updateSettings.mutate(next);
          }}
        />
      )}

      {/* Core Safety Guardrails Viewer */}
      {activeTab === 'updates' && (
      <Card className="p-4 sm:p-5 space-y-3">
        <div className="flex items-start gap-3">
          <div className="w-9 h-9 rounded-xl bg-emerald-500/15 text-emerald-500 flex items-center justify-center shrink-0">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div className="min-w-0">
            <h3 className="text-sm font-bold">{t.guardrailsTitle}</h3>
            <p className="text-xs text-[var(--muted-text)] mt-0.5">{t.guardrailsDesc}</p>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
          {guardrails.map((g) => (
            <div
              key={g.id}
              className="rounded-xl border border-[var(--surface-border)] p-3 text-xs space-y-1.5 min-w-0"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-bold truncate">
                  {language === 'ar' ? g.name_ar : g.name}
                </span>
                <div className="flex items-center gap-1.5 shrink-0">
                  {g.immutable && (
                    <Badge variant="success">
                      <Lock className="w-3 h-3" />
                      {t.immutableBadge}
                    </Badge>
                  )}
                  <Badge variant={g.active ? 'info' : 'neutral'}>
                    <CheckCircle2 className="w-3 h-3" />
                    {g.active ? t.statusActive : t.statusOff}
                  </Badge>
                </div>
              </div>
              <p className="text-[11px] text-[var(--muted-text)] leading-relaxed">
                {language === 'ar' ? g.description_ar : g.description}
              </p>
              {g.ports.length > 0 && (
                <p dir="ltr" className="text-[10px] font-mono text-[var(--muted-text)]">
                  {t.portsLabel}: {g.ports.join(', ')}
                </p>
              )}
            </div>
          ))}
        </div>
      </Card>
      )}
    </div>
  );
};
