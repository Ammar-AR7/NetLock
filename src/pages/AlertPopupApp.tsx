import React, { useEffect, useState } from 'react';
import { AlertTriangle, FolderTree, Network, ShieldAlert, ShieldBan, ShieldCheck, X } from 'lucide-react';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { NetLockLogo } from '@/components/brand/NetLockLogo';
import { useTranslation } from '@/core/i18n/useTranslation';
import {
  dismissAlertPopup,
  fetchPendingAlerts,
  listenAlertsUpdated,
  resolveAskPrompt,
  resolveQuotaAlertPrompt,
} from '@/core/ipc/client';
import { syncThemeDom, useUIStore } from '@/core/store/useUIStore';
import { formatBytes, formatIconSrc } from '@/core/utils/format';
import type { PendingAlertsSnapshot } from '@/types/ipc';

export const AlertPopupApp: React.FC = () => {
  const { t, isRtl } = useTranslation();
  const uiState = useUIStore();
  const [alerts, setAlerts] = useState<PendingAlertsSnapshot>({
    ask_prompts: [],
    quota_alerts: [],
  });
  const [busyId, setBusyId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  useEffect(() => {
    syncThemeDom(uiState);
  }, [uiState]);

  useEffect(() => {
    let active = true;
    void fetchPendingAlerts().then((snap) => {
      if (active) setAlerts(snap);
    });

    let unlisten: () => void = () => {};
    void listenAlertsUpdated((snap) => {
      if (active) setAlerts(snap);
    }).then((fn) => {
      unlisten = fn;
    });

    return () => {
      active = false;
      unlisten();
    };
  }, []);

  const currentQuota = alerts.quota_alerts[0] ?? null;
  const currentAsk = !currentQuota ? alerts.ask_prompts[0] ?? null : null;
  const askIconSrc = formatIconSrc(currentAsk?.icon_base64);
  const totalCount = alerts.quota_alerts.length + alerts.ask_prompts.length;

  return (
    <div
      dir={isRtl ? 'rtl' : 'ltr'}
      className="h-screen w-screen overflow-hidden bg-[var(--background)] text-[var(--foreground)] p-2.5 flex flex-col"
    >
      <div className="flex-1 rounded-2xl border border-[var(--surface-border)] bg-[var(--surface-card)] p-3.5 shadow-xl flex flex-col justify-between gap-2.5 overflow-hidden">
        {/* Top Bar */}
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            <NetLockLogo variant="icon" size={22} />
            <span className="text-xs font-black truncate">
              {currentQuota ? t.quotaWindowTitle : t.askWindowTitle}
            </span>
            {totalCount > 1 && <Badge variant="primary">1 / {totalCount}</Badge>}
          </div>
          <button
            type="button"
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
                  <Badge variant="warning">{currentQuota.period}</Badge>
                  <span dir="ltr" className="font-mono font-bold">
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

        {/* Ask-to-Connect Prompt */}
        {currentAsk && (
          <>
            <div className="space-y-2 min-w-0">
              <div className="flex items-center gap-2.5 min-w-0">
                {askIconSrc ? (
                  <img
                    src={askIconSrc}
                    alt={currentAsk.app_name}
                    className="w-9 h-9 rounded-xl bg-slate-500/10 p-1 object-contain shrink-0"
                  />
                ) : (
                  <div className="w-9 h-9 rounded-xl bg-[var(--primary-soft)] text-[var(--primary-color)] flex items-center justify-center shrink-0">
                    <ShieldAlert className="w-5 h-5" />
                  </div>
                )}
                <div className="min-w-0 flex-1">
                  <p className="text-sm font-bold truncate">{currentAsk.app_name}</p>
                  <p dir="ltr" className="text-[11px] font-mono text-[var(--muted-text)] truncate">
                    {currentAsk.exe_path}
                  </p>
                </div>
              </div>

              <div className="rounded-xl border border-[var(--surface-border)] bg-slate-500/5 p-2.5 space-y-1 text-[11px]">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[var(--muted-text)]">{t.askTargetLabel}</span>
                  <span dir="ltr" className="font-mono font-bold truncate">
                    {currentAsk.remote_addr}:{currentAsk.remote_port} ({currentAsk.protocol})
                  </span>
                </div>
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
          </>
        )}

        {actionError && (
          <p dir="ltr" className="text-[10px] font-mono text-rose-500 truncate">
            {actionError}
          </p>
        )}

        {!currentQuota && !currentAsk && (
          <div className="flex-1 flex items-center justify-center text-xs text-[var(--muted-text)]">
            No pending alerts
          </div>
        )}
      </div>
    </div>
  );
};
