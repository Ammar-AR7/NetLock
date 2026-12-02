import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  BellRing,
  Check,
  CheckCircle2,
  Lock,
  Palette,
  Play,
  RotateCcw,
  Settings as SettingsIcon,
  ShieldCheck,
  Terminal,
  Trash2,
  Wrench,
} from 'lucide-react';
import { useShallow } from 'zustand/react/shallow';
import { Badge } from '@/components/ui/Badge';
import { NetLockLogo } from '@/components/brand/NetLockLogo';
import { Button } from '@/components/ui/Button';
import { Card } from '@/components/ui/Card';
import { ColorPickerPopover } from '@/components/ui/ColorPickerPopover';
import { ConfirmModal } from '@/components/ui/ConfirmModal';
import { Input } from '@/components/ui/Input';
import { PageIntroBanner } from '@/components/ui/PageIntroBanner';
import { Switch } from '@/components/ui/Switch';
import { useTranslation } from '@/core/i18n/useTranslation';
import {
  previewAlertPopup,
  runServiceAction,
  setAutostartEnabled,
} from '@/core/ipc/client';
import {
  useHostStatusQuery,
  useNetLockMutations,
  useSnapshotQuery,
} from '@/core/query/useNetLockData';
import { useUIStore } from '@/core/store/useUIStore';
import {
  THEME_PRESETS,
  getPaletteContrastReport,
  type SupportedFontFamily,
  type SupportedTheme,
} from '@/core/theme/palette';
import type { CoreGuardrail, ServiceAction } from '@/types/ipc';

const BASELINE_GUARDRAILS: CoreGuardrail[] = [
  {
    id: 'guard_loopback',
    name: 'Loopback (127.0.0.1 / ::1)',
    name_ar: 'الاتصال المحلي (Loopback)',
    category: 'loopback',
    description: 'Always permits localhost IPC and local loopback sockets so Tauri and local tools never break.',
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
    description: 'Permits DHCP lease renewal on UDP 67/68 and 546/547.',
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
    description: 'Permits system DNS resolution (UDP/TCP 53).',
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
    description: 'Protects port 3389 remote desktop administration from accidental firewall lockout.',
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
    description: 'Permits warp-svc.exe while WFP blocks non-whitelisted apps pre-tunnel.',
    description_ar: 'يسمح بخدمة Cloudflare WARP مع بقاء حظر التطبيقات غير المصرح بها فعالاً قبل التغليف.',
    immutable: false,
    executables: ['C:\\Program Files\\Cloudflare\\Cloudflare WARP\\warp-svc.exe'],
    ports: [2408, 500, 1701, 4500, 443],
    active: true,
  },
  {
    id: 'guard_encrypted_dns',
    name: 'Encrypted DNS (DoH / DoT / DNSCrypt)',
    name_ar: 'نظام DNS المشفر (DoH / DoT / DNSCrypt)',
    category: 'encrypted_dns',
    description: 'Permits DoH (443), DoT (853), and DNSCrypt (443/5443) resolvers.',
    description_ar: 'يسمح ببروتوكولات DNS المشفرة لحماية استعلامات الأسماء من الانقطاع.',
    immutable: false,
    executables: ['C:\\Windows\\System32\\svchost.exe'],
    ports: [853, 5443],
    active: true,
  },
];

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
      setTheme: s.setTheme,
      setLanguage: s.setLanguage,
      setFontSize: s.setFontSize,
      setFontFamily: s.setFontFamily,
      applyColorPreset: s.applyColorPreset,
      setCustomAccentHex: s.setCustomAccentHex,
      commitCustomAccentHex: s.commitCustomAccentHex,
      setElementColor: s.setElementColor,
      resetColorsToDefault: s.resetColorsToDefault,
    }))
  );
  const hostStatus = useHostStatusQuery();
  const connected = hostStatus.data?.connection.connected ?? false;
  const snapshotQuery = useSnapshotQuery(connected);
  const { updateSettings } = useNetLockMutations();

  const [hexInput, setHexInput] = useState(ui.customColors.primaryAccent);
  const [colorSaved, setColorSaved] = useState(false);
  const [svcFeedback, setSvcFeedback] = useState<string | null>(null);
  const [svcBusy, setSvcBusy] = useState(false);
  const [fullUninstallOpen, setFullUninstallOpen] = useState(false);
  const appearanceSyncTimerRef = useRef<number | null>(null);
  const colorSavedTimerRef = useRef<number | null>(null);
  const latestSettingsRef = useRef(snapshotQuery.data?.settings);
  latestSettingsRef.current = snapshotQuery.data?.settings;

  const contrastReport = getPaletteContrastReport(ui.customColors);
  const guardrails = snapshotQuery.data?.guardrails ?? BASELINE_GUARDRAILS;
  const engineStatus = snapshotQuery.data?.engine_status;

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

      {/* Brand Lockup About Card */}
      <Card className="p-4 sm:p-5 flex flex-wrap items-center justify-between gap-3">
        <NetLockLogo variant="horizontal" size={42} />
        <div className="flex items-center gap-2">
          <Badge variant="primary">v1.0.3</Badge>
          <Badge variant={connected ? 'success' : 'warning'}>
            {connected ? t.serviceConnectedBadge : t.serviceOfflineBadge}
          </Badge>
        </div>
      </Card>

      {/* Appearance Studio (NetLock Theme Engine) */}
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
                setHexInput('#0EA5E9');
                syncServiceAppearance(ui.language, ui.theme, 'sky');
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
                    syncServiceAppearance(ui.language, mode, ui.customColors.primaryAccent);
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
                    syncServiceAppearance(lang, ui.theme, ui.customColors.primaryAccent);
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
                    setHexInput(preset.accent);
                    syncServiceAppearance(ui.language, ui.theme, preset.accent);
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
                  syncServiceAppearance(ui.language, ui.theme, val);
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
                      syncServiceAppearance(ui.language, 'custom', ui.customColors.primaryAccent);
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

      {/* Engine & Windows Service Diagnostics */}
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

      {/* Core Safety Guardrails Viewer */}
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
    </div>
  );
};
