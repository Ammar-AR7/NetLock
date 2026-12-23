import React, { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  FolderOpen,
  FolderTree,
  Network,
  PackagePlus,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  X,
} from 'lucide-react';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { NetLockLogo } from '@/components/brand/NetLockLogo';
import { useTranslation } from '@/core/i18n/useTranslation';
import {
  dismissAlertPopup,
  fetchPendingAlerts,
  listenAlertsUpdated,
  openPathInExplorer,
  resolveAskPrompt,
  resolveQuotaAlertPrompt,
} from '@/core/ipc/client';
import { syncThemeDom, useUIStore } from '@/core/store/useUIStore';
import { formatBytes, formatIconSrc } from '@/core/utils/format';
import type { PendingAlertsSnapshot } from '@/types/ipc';

export const AlertPopupApp: React.FC = () => {
  const { t, isRtl } = useTranslation();
  const theme = useUIStore((s) => s.theme);
  const language = useUIStore((s) => s.language);
  const fontSize = useUIStore((s) => s.fontSize);
  const fontFamily = useUIStore((s) => s.fontFamily);
  const primaryColor = useUIStore((s) => s.primaryColor);
  const customColors = useUIStore((s) => s.customColors);
  const [alerts, setAlerts] = useState<PendingAlertsSnapshot>({
    ask_prompts: [],
    quota_alerts: [],
  });
  const [busyId, setBusyId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [copiedPath, setCopiedPath] = useState(false);
  const copiedTimerRef = useRef<number | null>(null);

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
    const onStorage = (e: StorageEvent) => {
      if (e.key === 'netlock-ui-preferences' || e.key === null) {
        void useUIStore.persist.rehydrate();
      }
    };
    window.addEventListener('storage', onStorage);
    return () => window.removeEventListener('storage', onStorage);
  }, []);

  useEffect(() => {
    let active = true;
    void fetchPendingAlerts().then((snap) => {
      if (active) setAlerts(snap);
    });

    let unlisten: () => void = () => {};
    void listenAlertsUpdated((snap) => {
      if (active) setAlerts(snap);
    }).then((fn) => {
      if (active) {
        unlisten = fn;
      } else {
        fn();
      }
    });

    return () => {
      active = false;
      unlisten();
      if (copiedTimerRef.current !== null) {
        window.clearTimeout(copiedTimerRef.current);
      }
    };
  }, []);

  const currentQuota = alerts.quota_alerts[0] ?? null;
  const currentAsk = !currentQuota ? (alerts.ask_prompts[0] ?? null) : null;
  const isNewInstall = Boolean(
    currentAsk && (currentAsk.is_new_install || currentAsk.reason === 'new_install')
  );
  const askIconSrc = formatIconSrc(currentAsk?.icon_base64);
  const totalCount = alerts.quota_alerts.length + alerts.ask_prompts.length;

  useEffect(() => {
    setActionError(null);
    setCopiedPath(false);
  }, [currentAsk?.prompt_id, currentQuota?.alert_id]);

  const handleOpenFolder = async (exePath: string) => {
    setActionError(null);
    try {
      await openPathInExplorer(exePath);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : t.openFolderError);
    }
  };

  const handleCopyPath = async (exePath: string) => {
    try {
      await navigator.clipboard.writeText(exePath);
      setCopiedPath(true);
      if (copiedTimerRef.current !== null) {
        window.clearTimeout(copiedTimerRef.current);
      }
      copiedTimerRef.current = window.setTimeout(() => {
        copiedTimerRef.current = null;
        setCopiedPath(false);
      }, 1800);
    } catch {
      // Ignore clipboard failure in restricted webview contexts
    }
  };

  return (
    <div
      dir={isRtl ? 'rtl' : 'ltr'}
      className="h-screen w-screen overflow-hidden bg-[var(--background)] text-[var(--foreground)] p-2.5 flex flex-col"
    >
      <div
        className={`flex-1 rounded-2xl border bg-[var(--surface-card)] p-3.5 shadow-xl flex flex-col justify-between gap-2.5 overflow-hidden ${
          isNewInstall ? 'border-emerald-500/45' : 'border-[var(--surface-border)]'
        }`}
      >
        {/* Top Bar */}
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            <NetLockLogo variant="icon" size={22} />
            <span className="text-xs font-black truncate">
              {currentQuota
                ? t.quotaWindowTitle
                : isNewInstall
                  ? t.newInstallAlertTitle
                  : t.askWindowTitle}
            </span>
            {totalCount > 1 && <Badge variant="primary">1 / {totalCount}</Badge>}
          </div>
          <button
            type="button"
            aria-label={t.dismissAll}
            title={t.dismissAll}
            onClick={() => void dismissAlertPopup()}
            className="p-1 rounded-lg text-[var(--muted-text)] hover:text-[var(--foreground)] hover:bg-slate-500/10"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Quota Threshold Alert */}
        {currentQuota && (
          <>
            <div className="space-y-2.5 min-w-0">
              <div className="flex items-start gap-2.5">
                <div className="w-9 h-9 rounded-xl bg-amber-500/15 text-amber-500 flex items-center justify-center shrink-0">
                  <AlertTriangle className="w-5 h-5" />
                </div>
                <div className="min-w-0 flex-1">
                  <p className="text-sm font-bold truncate">{currentQuota.profile_name}</p>
                  <p className="text-[11px] text-[var(--muted-text)]">{t.quotaWindowSubtitle}</p>
                </div>
              </div>

              <div className="rounded-xl border border-[var(--surface-border)] bg-slate-500/5 p-2.5 space-y-1.5 text-xs">
                <div className="flex items-center justify-between">
                  <Badge variant="warning">
                    {currentQuota.period === 'daily' ? t.quotaDaily : t.quotaMonthly}
                  </Badge>
                  <span dir="ltr" className="font-mono font-bold select-text">
                    {formatBytes(currentQuota.bytes_used)} /{' '}
                    {formatBytes(currentQuota.quota_limit_bytes)}
                  </span>
                </div>
                <div className="h-2 rounded-full bg-slate-500/15 overflow-hidden">
                  <div
                    className="h-full bg-rose-500 rounded-full"
                    style={{
                      width: `${Math.min(
                        100,
                        Math.round(
                          (currentQuota.bytes_used / Math.max(1, currentQuota.quota_limit_bytes)) *
                            100
                        )
                      )}%`,
                    }}
                  />
                </div>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2">
              <Button
                variant="danger"
                size="sm"
                disabled={busyId === currentQuota.alert_id}
                onClick={() => {
                  setBusyId(currentQuota.alert_id);
                  setActionError(null);
                  void resolveQuotaAlertPrompt(
                    currentQuota.alert_id,
                    currentQuota.profile_id,
                    'cut'
                  )
                    .catch((err) =>
                      setActionError(err instanceof Error ? err.message : String(err))
                    )
                    .finally(() => setBusyId(null));
                }}
              >
                <ShieldBan className="w-4 h-4" />
                <span>{t.quotaCutBtn}</span>
              </Button>
              <Button
                variant="success"
                size="sm"
                disabled={busyId === currentQuota.alert_id}
                onClick={() => {
                  setBusyId(currentQuota.alert_id);
                  setActionError(null);
                  void resolveQuotaAlertPrompt(
                    currentQuota.alert_id,
                    currentQuota.profile_id,
                    'continue'
                  )
                    .catch((err) =>
                      setActionError(err instanceof Error ? err.message : String(err))
                    )
                    .finally(() => setBusyId(null));
                }}
              >
                <ShieldCheck className="w-4 h-4" />
                <span>{t.quotaContinueBtn}</span>
              </Button>
            </div>
          </>
        )}

        {/* Ask-to-Connect / New App Installed Prompt */}
        {currentAsk && (
          <>
            <div className="space-y-2 min-w-0">
              {isNewInstall && (
                <div className="flex items-center gap-2 rounded-xl border border-emerald-500/35 bg-gradient-to-r from-emerald-500/15 via-sky-500/10 to-emerald-500/10 px-2.5 py-1.5 text-[11px]">
                  <PackagePlus className="w-4 h-4 text-emerald-500 shrink-0" />
                  <div className="min-w-0 flex-1">
                    <p className="font-bold text-emerald-500 leading-tight truncate">
                      {t.newInstallAlertTitle}
                    </p>
                    <p className="text-[10px] text-[var(--muted-text)] leading-tight truncate">
                      {t.newInstallAlertSubtitle}
                    </p>
                  </div>
                  {typeof currentAsk.network_capable === 'boolean' && (
                    <Badge
                      variant={currentAsk.network_capable ? 'info' : 'neutral'}
                      className="shrink-0 text-[10px]"
                    >
                      {currentAsk.network_capable ? t.networkCapableLabel : t.localUtilityLabel}
                    </Badge>
                  )}
                </div>
              )}

              <div className="flex items-center gap-2.5 min-w-0">
                {askIconSrc ? (
                  <img
                    src={askIconSrc}
                    alt={currentAsk.app_name}
                    className="w-9 h-9 rounded-xl bg-slate-500/10 p-1 object-contain shrink-0"
                  />
                ) : (
                  <div
                    className={`w-9 h-9 rounded-xl flex items-center justify-center shrink-0 ${
                      isNewInstall
                        ? 'bg-emerald-500/15 text-emerald-500'
                        : 'bg-[var(--primary-soft)] text-[var(--primary-color)]'
                    }`}
                  >
                    {isNewInstall ? (
                      <PackagePlus className="w-5 h-5" />
                    ) : (
                      <ShieldAlert className="w-5 h-5" />
                    )}
                  </div>
                )}
                <div className="min-w-0 flex-1">
                  <p className="text-sm font-bold truncate">{currentAsk.app_name}</p>
                  {currentAsk.publisher && (
                    <p className="text-[10px] text-[var(--muted-text)] truncate">
                      {currentAsk.publisher}
                    </p>
                  )}
                </div>
              </div>

              {/* Executable full path + Open Folder & Copy actions */}
              <div className="rounded-xl border border-[var(--surface-border)] bg-slate-500/5 p-2 space-y-1.5 text-[11px]">
                <p
                  dir="ltr"
                  title={currentAsk.exe_path}
                  className="font-mono text-[10.5px] leading-snug text-[var(--foreground)] break-all line-clamp-2 select-text"
                >
                  {currentAsk.exe_path}
                </p>
                <div className="flex items-center gap-1.5">
                  <Button
                    type="button"
                    size="xs"
                    variant="outline"
                    className="flex-1 h-7"
                    onClick={() => void handleOpenFolder(currentAsk.exe_path)}
                  >
                    <FolderOpen className="w-3.5 h-3.5" />
                    <span>{t.openFolderBtn}</span>
                  </Button>
                  <Button
                    type="button"
                    size="xs"
                    variant="ghost"
                    className="h-7 px-2.5"
                    onClick={() => void handleCopyPath(currentAsk.exe_path)}
                  >
                    {copiedPath ? (
                      <Check className="w-3.5 h-3.5 text-emerald-500" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" />
                    )}
                    <span>{copiedPath ? t.pathCopiedLabel : t.copyPathBtn}</span>
                  </Button>
                </div>
              </div>

              <div className="rounded-xl border border-[var(--surface-border)] bg-slate-500/5 p-2 space-y-1 text-[11px]">
                {!isNewInstall || currentAsk.remote_addr ? (
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[var(--muted-text)]">{t.askTargetLabel}</span>
                    <span dir="ltr" className="font-mono font-bold truncate select-text">
                      {currentAsk.remote_addr}:{currentAsk.remote_port} ({currentAsk.protocol})
                    </span>
                  </div>
                ) : currentAsk.install_dir ? (
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[var(--muted-text)] shrink-0">{t.installDirLabel}</span>
                    <span
                      dir="ltr"
                      title={currentAsk.install_dir}
                      className="font-mono font-semibold truncate select-text"
                    >
                      {currentAsk.install_dir}
                    </span>
                  </div>
                ) : null}
                <div className="flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1 text-[var(--muted-text)]">
                    <Network className="w-3 h-3" />
                    {t.askProfileLabel}
                  </span>
                  <span className="font-semibold truncate">{currentAsk.network_name}</span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1 text-[var(--muted-text)]">
                    <FolderTree className="w-3 h-3" />
                    {t.askFamilyCountLabel}
                  </span>
                  <Badge variant="neutral">{currentAsk.family_member_count}</Badge>
                </div>
              </div>
            </div>

            <div className="grid grid-cols-3 gap-1.5 min-w-0">
              <Button
                variant="success"
                size="xs"
                className="min-w-0 whitespace-normal text-center leading-snug h-auto min-h-[38px] px-2 py-1.5"
                disabled={busyId === currentAsk.prompt_id}
                onClick={() => {
                  setBusyId(currentAsk.prompt_id);
                  setActionError(null);
                  void resolveAskPrompt(currentAsk.prompt_id, 'allow_with_family')
                    .catch((err) =>
                      setActionError(err instanceof Error ? err.message : String(err))
                    )
                    .finally(() => setBusyId(null));
                }}
              >
                <span>{t.allowWithFamilyBtn}</span>
              </Button>
              <Button
                variant="primary"
                size="xs"
                className="min-w-0 whitespace-normal text-center leading-snug h-auto min-h-[38px] px-2 py-1.5"
                disabled={busyId === currentAsk.prompt_id}
                onClick={() => {
                  setBusyId(currentAsk.prompt_id);
                  setActionError(null);
                  void resolveAskPrompt(currentAsk.prompt_id, 'allow_once_session')
                    .catch((err) =>
                      setActionError(err instanceof Error ? err.message : String(err))
                    )
                    .finally(() => setBusyId(null));
                }}
              >
                <span>{t.allowOnceSessionBtn}</span>
              </Button>
              <Button
                variant="danger"
                size="xs"
                className="min-w-0 whitespace-normal text-center leading-snug h-auto min-h-[38px] px-2 py-1.5"
                disabled={busyId === currentAsk.prompt_id}
                onClick={() => {
                  setBusyId(currentAsk.prompt_id);
                  setActionError(null);
                  void resolveAskPrompt(currentAsk.prompt_id, 'block')
                    .catch((err) =>
                      setActionError(err instanceof Error ? err.message : String(err))
                    )
                    .finally(() => setBusyId(null));
                }}
              >
                <span>{t.blockAppBtn}</span>
              </Button>
            </div>
            <div className="flex items-center gap-1.5 text-[10px]">
              <span className="text-[var(--muted-text)] shrink-0">
                {language === 'ar' ? 'سماح مؤقت:' : 'Timed Allow:'}
              </span>
              {[
                { secs: 300, label: language === 'ar' ? '5 د' : '5m' },
                { secs: 900, label: language === 'ar' ? '15 د' : '15m' },
                { secs: 3600, label: language === 'ar' ? '1 س' : '1h' },
              ].map((opt) => (
                <button
                  key={opt.secs}
                  type="button"
                  disabled={busyId === currentAsk.prompt_id}
                  onClick={() => {
                    setBusyId(currentAsk.prompt_id);
                    setActionError(null);
                    void resolveAskPrompt(currentAsk.prompt_id, {
                      allow_temporarily: { duration_secs: opt.secs },
                    })
                      .catch((err) =>
                        setActionError(err instanceof Error ? err.message : String(err))
                      )
                      .finally(() => setBusyId(null));
                  }}
                  className="px-2 py-0.5 rounded-lg border border-[var(--surface-border)] bg-slate-500/10 hover:bg-[var(--primary-soft)] hover:text-[var(--primary-color)] font-semibold transition-colors"
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </>
        )}

        {actionError && (
          <p dir="ltr" className="text-[10px] font-mono text-rose-500 truncate select-text">
            {actionError}
          </p>
        )}

        {!currentQuota && !currentAsk && (
          <div className="flex-1 flex items-center justify-center text-xs text-[var(--muted-text)]">
            {t.noPendingAlerts}
          </div>
        )}
      </div>
    </div>
  );
};
