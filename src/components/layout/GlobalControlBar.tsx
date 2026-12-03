import React, { useState } from 'react';
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Eye,
  Lock,
  Network,
  PauseCircle,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Wifi,
} from 'lucide-react';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { ConfirmModal } from '@/components/ui/ConfirmModal';
import { Switch } from '@/components/ui/Switch';
import { useTranslation } from '@/core/i18n/useTranslation';
import { useNetLockMutations } from '@/core/query/useNetLockData';
import { useTelemetryStore } from '@/core/store/useTelemetryStore';
import { formatSpeedBps } from '@/core/utils/format';
import { formatNetworkDisplayName, pickPrimaryNetwork } from '@/core/utils/network';
import type { FirewallMode, SystemSnapshot } from '@/types/ipc';

interface GlobalControlBarProps {
  snapshot: SystemSnapshot | null | undefined;
  connected: boolean;
}

export const GlobalControlBar: React.FC<GlobalControlBarProps> = ({ snapshot, connected }) => {
  const { t } = useTranslation();
  const { setFirewallMode, setUpdateBlock, setWarpDnsGuard, panicReset } = useNetLockMutations();
  const [panicOpen, setPanicOpen] = useState(false);

  const firewallMode: FirewallMode = snapshot?.settings.firewall_mode ?? 'whitelist_guard';
  const updateBlockEnabled = snapshot?.settings.windows_update_block_enabled ?? false;
  const warpGuardEnabled = snapshot?.settings.warp_dns_guard_enabled ?? true;
  const telemetryNetworks = useTelemetryStore((s) => s.activeNetworks);
  const telemetryUploadBps = useTelemetryStore((s) => s.totalUploadBps);
  const telemetryDownloadBps = useTelemetryStore((s) => s.totalDownloadBps);

  const networks = telemetryNetworks.length > 0 ? telemetryNetworks : (snapshot?.active_networks ?? []);
  const primaryNet = pickPrimaryNetwork(networks);

  const totalUploadBps =
    telemetryNetworks.length > 0
      ? telemetryUploadBps
      : networks.reduce((sum, n) => sum + n.upload_bps, 0);
  const totalDownloadBps =
    telemetryNetworks.length > 0
      ? telemetryDownloadBps
      : networks.reduce((sum, n) => sum + n.download_bps, 0);

  const globalError =
    setFirewallMode.error ||
    setUpdateBlock.error ||
    setWarpDnsGuard.error ||
    panicReset.error;

  const modes: Array<{
    id: FirewallMode;
    label: string;
    tooltip: string;
    icon: React.ComponentType<{ className?: string }>;
    activeStyle: string;
  }> = [
    {
      id: 'whitelist_guard',
      label: t.modeWhitelistShort,
      tooltip: t.modeWhitelistTooltip,
      icon: ShieldCheck,
      activeStyle: 'bg-emerald-600 text-white shadow-sm shadow-emerald-600/25',
    },
    {
      id: 'monitor_only',
      label: t.modeMonitorShort,
      tooltip: t.modeMonitorTooltip,
      icon: Eye,
      activeStyle: 'bg-amber-500 text-slate-950 shadow-sm shadow-amber-500/25',
    },
    {
      id: 'paused',
      label: t.modePaused,
      tooltip: t.modePausedTooltip,
      icon: PauseCircle,
      activeStyle: 'bg-rose-600 text-white shadow-sm shadow-rose-600/25',
    },
  ];

  return (
    <>
      <div className="rounded-2xl border border-[var(--surface-border)] bg-[var(--surface-card)] p-3 sm:p-4 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-3">
          {/* Segmented Mode Control */}
          <div data-tour="global-modes" className="flex flex-wrap items-center gap-2 min-w-0">
            <span className="text-[11px] font-bold uppercase tracking-wide text-[var(--muted-text)] px-1">
              {t.modeLabel}
            </span>
            <div className="inline-flex flex-wrap items-center gap-1 rounded-2xl border border-[var(--surface-border)] bg-slate-500/5 p-1">
              {modes.map((m) => {
                const Icon = m.icon;
                const active = firewallMode === m.id;
                return (
                  <button
                    key={m.id}
                    type="button"
                    title={m.tooltip}
                    disabled={!connected || setFirewallMode.isPending}
                    onClick={() => setFirewallMode.mutate(m.id)}
                    className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-bold transition-all disabled:opacity-60 ${
                      active
                        ? m.activeStyle
                        : 'text-[var(--muted-text)] hover:text-[var(--foreground)] hover:bg-slate-500/10'
                    }`}
                  >
                    <Icon className="w-3.5 h-3.5 shrink-0" />
                    <span>{m.label}</span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Pill Toggles + Panic Reset */}
          <div data-tour="global-toggles" className="flex flex-wrap items-center gap-2 sm:gap-2.5 min-w-0">
            <div className="inline-flex items-center gap-2 rounded-xl border border-[var(--surface-border)] bg-slate-500/5 px-3 py-1.5">
              <RefreshCw
                className={`w-3.5 h-3.5 shrink-0 ${
                  updateBlockEnabled ? 'text-rose-500' : 'text-[var(--muted-text)]'
                }`}
              />
              <span className="text-xs font-semibold text-[var(--foreground)] whitespace-nowrap">
                {t.updateBlock}
              </span>
              <Switch
                size="sm"
                checked={updateBlockEnabled}
                disabled={!connected || setUpdateBlock.isPending}
                activeColor="#EF4444"
                ariaLabel={t.updateBlock}
                onChange={(next) => setUpdateBlock.mutate(next)}
              />
            </div>

            <div className="inline-flex items-center gap-2 rounded-xl border border-[var(--surface-border)] bg-slate-500/5 px-3 py-1.5">
              <Lock
                className={`w-3.5 h-3.5 shrink-0 ${
                  warpGuardEnabled ? 'text-emerald-500' : 'text-[var(--muted-text)]'
                }`}
              />
              <span className="text-xs font-semibold text-[var(--foreground)] whitespace-nowrap">
                {t.warpDnsGuard}
              </span>
              <Switch
                size="sm"
                checked={warpGuardEnabled}
                disabled={!connected || setWarpDnsGuard.isPending}
                activeColor="#10B981"
                ariaLabel={t.warpDnsGuard}
                onChange={(next) => setWarpDnsGuard.mutate(next)}
              />
            </div>

            <Button
              variant="outline"
              size="sm"
              disabled={!connected || panicReset.isPending}
              onClick={() => setPanicOpen(true)}
              className="border-rose-500/35 text-rose-500 hover:bg-rose-500/10"
            >
              <RotateCcw className="w-3.5 h-3.5 shrink-0" />
              <span>{t.panicReset}</span>
            </Button>
          </div>
        </div>

        {/* Live Active Network & Speed Strip */}
        <div className="mt-3 pt-3 border-t border-[var(--surface-border)] flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex flex-wrap items-center gap-2 min-w-0">
            <div className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-xl bg-[var(--primary-soft)] text-[var(--primary-color)] font-semibold min-w-0 max-w-full">
              {primaryNet?.kind === 'wifi' ? (
                <Wifi className="w-3.5 h-3.5 shrink-0" />
              ) : (
                <Network className="w-3.5 h-3.5 shrink-0" />
              )}
              <span className="truncate">
                {primaryNet ? formatNetworkDisplayName(primaryNet) : t.noActiveNetwork}
              </span>
            </div>

            {primaryNet && (
              <Badge variant="neutral" className="max-w-[260px] min-w-0">
                <span className="truncate">
                  {t.profileLabel}: {primaryNet.assigned_profile_name}
                </span>
              </Badge>
            )}

            {primaryNet?.is_vpn_or_warp && (
              <Badge variant="info">
                <ShieldCheck className="w-3 h-3" />
                {t.vpnActiveBadge}
              </Badge>
            )}

            {firewallMode === 'whitelist_guard' ? (
              <Badge variant="success">{t.modeWhitelistGuard}</Badge>
            ) : firewallMode === 'paused' ? (
              <Badge variant="danger">
                <AlertTriangle className="w-3 h-3" />
                {t.modePaused}
              </Badge>
            ) : (
              <Badge variant="warning">{t.modeMonitorOnly}</Badge>
            )}
          </div>

          <div
            dir="ltr"
            className="flex items-center gap-3 font-mono text-xs font-semibold shrink-0"
          >
            <span className="inline-flex items-center gap-1 text-emerald-500">
              <ArrowDown className="w-3.5 h-3.5" />
              {formatSpeedBps(totalDownloadBps)}
            </span>
            <span className="inline-flex items-center gap-1 text-orange-500">
              <ArrowUp className="w-3.5 h-3.5" />
              {formatSpeedBps(totalUploadBps)}
            </span>
          </div>
        </div>

        {globalError && (
          <div
            dir="ltr"
            className="mt-2.5 rounded-xl border border-rose-500/35 bg-rose-500/10 px-3 py-1.5 text-[11px] font-mono text-rose-500 break-all"
          >
            {globalError instanceof Error ? globalError.message : String(globalError)}
          </div>
        )}

        {panicReset.isSuccess && !globalError && (
          <div className="mt-2.5 rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-3 py-1.5 text-xs font-semibold text-emerald-500">
            {t.panicResetSuccess}
          </div>
        )}
      </div>

      <ConfirmModal
        open={panicOpen}
        title={t.panicResetTitle}
        description={t.panicResetDesc}
        confirmLabel={t.confirmAction}
        cancelLabel={t.cancel}
        variant="danger"
        busy={panicReset.isPending}
        onCancel={() => setPanicOpen(false)}
        onConfirm={() => {
          panicReset.mutate(undefined, {
            onSettled: () => setPanicOpen(false),
          });
        }}
      />
    </>
  );
};
