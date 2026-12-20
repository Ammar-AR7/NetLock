import React, { useEffect, useRef, useState } from 'react';
import { Link } from '@tanstack/react-router';
import { useIsMutating, useQueryClient } from '@tanstack/react-query';
import { AlertCircle, BookOpen, Play, RefreshCw, ShieldAlert, Terminal } from 'lucide-react';
import { Button } from '@/components/ui/Button';
import { useTranslation } from '@/core/i18n/useTranslation';
import { runServiceAction } from '@/core/ipc/client';
import { QUERY_KEYS, useNetLockMutations } from '@/core/query/useNetLockData';
import type { EngineStatus, FirewallMode, HostStatusResponse, ServiceAction } from '@/types/ipc';

interface ServiceStatusBannerProps {
  hostStatus: HostStatusResponse | undefined;
  engineStatus?: EngineStatus;
  firewallMode?: FirewallMode;
}

export const ServiceStatusBanner: React.FC<ServiceStatusBannerProps> = ({
  hostStatus,
  engineStatus,
  firewallMode,
}) => {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const { setFirewallMode } = useNetLockMutations();
  const isSwitchingMode = useIsMutating({ mutationKey: ['netlock', 'set_firewall_mode'] }) > 0;
  const [actionError, setActionError] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState<ServiceAction | null>(null);
  const timersRef = useRef<number[]>([]);

  useEffect(() => {
    return () => {
      for (const timer of timersRef.current) {
        window.clearTimeout(timer);
      }
      timersRef.current = [];
    };
  }, []);

  const handleAction = async (action: ServiceAction) => {
    setBusyAction(action);
    setActionError(null);
    try {
      await runServiceAction(action);
      const t1 = window.setTimeout(() => {
        void queryClient.invalidateQueries({ queryKey: QUERY_KEYS.hostStatus });
      }, 1200);
      const t2 = window.setTimeout(() => {
        void queryClient.invalidateQueries({ queryKey: QUERY_KEYS.hostStatus });
      }, 2800);
      timersRef.current.push(t1, t2);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyAction(null);
    }
  };

  if (!hostStatus || !hostStatus.connection.connected) {
    if (!hostStatus) return null;
    return (
      <div className="rounded-2xl border border-amber-500/35 bg-amber-500/10 p-3.5 sm:p-4 text-xs sm:text-sm">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-3 min-w-0 flex-1">
            <div className="w-9 h-9 rounded-xl bg-amber-500/20 text-amber-500 flex items-center justify-center shrink-0">
              <ShieldAlert className="w-5 h-5" />
            </div>
            <div className="min-w-0 space-y-1">
              <p className="font-bold text-[var(--foreground)]">{t.serviceDisconnectedTitle}</p>
              <p className="text-xs text-[var(--muted-text)] leading-relaxed">
                {t.serviceDisconnectedDesc}
              </p>
              {(hostStatus.connection.last_error || actionError) && (
                <p
                  dir="ltr"
                  className="inline-flex items-center gap-1.5 text-[11px] font-mono text-amber-600 dark:text-amber-300 break-all"
                >
                  <AlertCircle className="w-3.5 h-3.5 shrink-0" />
                  <span>{actionError || hostStatus.connection.last_error}</span>
                </p>
              )}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {!hostStatus.diagnostics.service_installed ? (
              <Button
                size="sm"
                variant="primary"
                disabled={busyAction !== null}
                onClick={() => void handleAction('install_and_start')}
              >
                <Play className="w-3.5 h-3.5" />
                <span>{t.serviceInstallStart}</span>
              </Button>
            ) : (
              <Button
                size="sm"
                variant="primary"
                disabled={busyAction !== null}
                onClick={() => void handleAction('start')}
              >
                <Play className="w-3.5 h-3.5" />
                <span>{t.serviceStart}</span>
              </Button>
            )}
            <Button
              size="sm"
              variant="outline"
              disabled={busyAction !== null}
              onClick={() => void handleAction('console_dev')}
            >
              <Terminal className="w-3.5 h-3.5" />
              <span>{t.serviceConsoleDev}</span>
            </Button>
          </div>
        </div>
      </div>
    );
  }

  const wfpZeroWarning =
    !isSwitchingMode &&
    Boolean(engineStatus) &&
    Boolean(firewallMode && firewallMode !== 'paused') &&
    (engineStatus?.wfp_filter_count ?? 0) === 0;
  const engineLastError = engineStatus?.last_error?.trim() || null;

  if (!wfpZeroWarning && !engineLastError) {
    return null;
  }

  return (
    <div className="rounded-2xl border border-rose-500/40 bg-rose-500/10 p-3.5 sm:p-4 text-xs sm:text-sm">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-3 min-w-0 flex-1">
          <div className="w-9 h-9 rounded-xl bg-rose-500/20 text-rose-500 flex items-center justify-center shrink-0">
            <ShieldAlert className="w-5 h-5" />
          </div>
          <div className="min-w-0 space-y-1">
            <p className="font-bold text-[var(--foreground)]">
              {wfpZeroWarning ? t.wfpInactiveTitle : t.engineErrorTitle}
            </p>
            {wfpZeroWarning && (
              <p className="text-xs text-[var(--muted-text)] leading-relaxed">
                {t.wfpInactiveDesc}
              </p>
            )}
            {engineLastError && (
              <p
                dir="ltr"
                className="inline-flex items-center gap-1.5 text-[11px] font-mono text-rose-600 dark:text-rose-300 break-all"
              >
                <AlertCircle className="w-3.5 h-3.5 shrink-0" />
                <span>{engineLastError}</span>
              </p>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {firewallMode && (
            <Button
              size="sm"
              variant="primary"
              disabled={setFirewallMode.isPending}
              onClick={() => setFirewallMode.mutate(firewallMode)}
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${setFirewallMode.isPending ? 'animate-spin' : ''}`}
              />
              <span>{t.retryRulesBtn}</span>
            </Button>
          )}
          <Link
            to="/guide"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl border border-[var(--surface-border)] bg-[var(--surface-card)] text-xs font-bold text-[var(--foreground)] hover:bg-slate-500/10 transition-colors"
          >
            <BookOpen className="w-3.5 h-3.5 text-[var(--primary-color)]" />
            <span>{t.openGuideBtn}</span>
          </Link>
        </div>
      </div>
    </div>
  );
};
