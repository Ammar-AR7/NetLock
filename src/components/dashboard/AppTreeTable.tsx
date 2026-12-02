import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  BadgeCheck,
  BarChart2,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Cpu,
  ExternalLink,
  FolderTree,
  Gauge,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { Badge } from '@/components/ui/Badge';
import { Switch } from '@/components/ui/Switch';
import { useTranslation } from '@/core/i18n/useTranslation';
import { useTelemetryStore } from '@/core/store/useTelemetryStore';
import { formatBytes, formatIconSrc, formatSpeedBps } from '@/core/utils/format';
import {
  type AppExecutable,
  type AppFamily,
  type AppGroupingReason,
  type AppPeriodUsage,
  type AppTrafficStats,
  type RuleAction,
  type SpeedLimitRule,
  type SpeedLimitTarget,
  type TrafficPriority,
  resolveEffectiveAction,
} from '@/types/ipc';
import { SpeedLimitEditorModal } from './SpeedLimitPopover';

interface AppTreeTableProps {
  families: AppFamily[];
  trafficStats?: AppTrafficStats[];
  periodUsageByApp?: Map<string, AppPeriodUsage>;
  periodActive?: boolean;
  searchQuery?: string;
  expandedFamilies: Record<string, boolean>;
  onToggleExpand: (familyId: string) => void;
  onSetFamilyRule: (familyId: string, action: RuleAction) => void;
  onSetExecutableRule: (exeId: string, action: RuleAction) => void;
  onSetSpeedLimit: (target: SpeedLimitTarget, limit: SpeedLimitRule) => void;
  onInspectFamily?: (family: AppFamily) => void;
  onJumpToStandalone?: (runtimeName: string) => void;
  busy?: boolean;
}

function matchesSearchText(q: string, ...fields: Array<string | null | undefined>): boolean {
  if (!q) return false;
  return fields.some((f) => (f ? f.toLowerCase().includes(q) : false));
}

interface LimitEditState {
  target: SpeedLimitTarget;
  title: string;
  limit: SpeedLimitRule;
}

export const AppTreeTable: React.FC<AppTreeTableProps> = ({
  families,
  trafficStats,
  periodUsageByApp,
  periodActive = false,
  searchQuery = '',
  expandedFamilies,
  onToggleExpand,
  onSetFamilyRule,
  onSetExecutableRule,
  onSetSpeedLimit,
  onInspectFamily,
  onJumpToStandalone,
  busy = false,
}) => {
  const { t, isRtl } = useTranslation();
  const [limitEdit, setLimitEdit] = useState<LimitEditState | null>(null);
  const telemetryApps = useTelemetryStore((s) => s.apps);
  const effectiveStats = telemetryApps.length > 0 ? telemetryApps : (trafficStats ?? []);
  const normQuery = searchQuery.trim().toLowerCase();

  const { statsByAppId, statsByPath } = useMemo(() => {
    const byId = new Map<string, AppTrafficStats>();
    const byPath = new Map<string, AppTrafficStats>();
    const mergeInto = (map: Map<string, AppTrafficStats>, key: string, s: AppTrafficStats) => {
      const prev = map.get(key);
      if (!prev) {
        map.set(key, { ...s });
      } else {
        prev.upload_bps += s.upload_bps;
        prev.download_bps += s.download_bps;
        prev.upload_bytes_active_network += s.upload_bytes_active_network;
        prev.download_bytes_active_network += s.download_bytes_active_network;
        prev.upload_bytes_total += s.upload_bytes_total;
        prev.download_bytes_total += s.download_bytes_total;
        prev.active_connections += s.active_connections;
      }
    };
    for (const s of effectiveStats) {
      mergeInto(byId, s.app_id, s);
      if (s.exe_path) {
        mergeInto(byPath, s.exe_path.trim().toLowerCase(), s);
      }
    }
    return { statsByAppId: byId, statsByPath: byPath };
  }, [effectiveStats]);

  const reasonLabel = (reason: AppGroupingReason): string => {
    switch (reason.kind) {
      case 'child_process':
        return `${t.reasonChildProcess} (${reason.parent_pid}→${reason.child_pid})`;
      case 'same_install_folder':
        return t.reasonSameFolder;
      case 'same_publisher':
        return t.reasonSamePublisher;
      case 'same_folder_and_publisher':
        return t.reasonSameFolderPub;
      default:
        return t.reasonRoot;
    }
  };

  const renderIcon = (iconB64: string | null, name: string) => {
    const src = formatIconSrc(iconB64);
    if (src) {
      return (
        <img
          src={src}
          alt={name}
          className="w-8 h-8 rounded-lg object-contain bg-slate-500/10 p-0.5 shrink-0"
        />
      );
    }
    return (
      <div className="w-8 h-8 rounded-lg bg-[var(--primary-soft)] text-[var(--primary-color)] flex items-center justify-center text-xs font-black shrink-0">
        {name.trim().charAt(0).toUpperCase() || 'A'}
      </div>
    );
  };

  const formatCapBadge = (rule: SpeedLimitRule): string => {
    const dl = rule.download_kbps ? `↓${rule.download_kbps}` : '';
    const ul = rule.upload_kbps ? `↑${rule.upload_kbps}` : '';
    if (!dl && !ul) return t.unlimited;
    return `${[dl, ul].filter(Boolean).join(' ')} KB/s`;
  };

  const renderPriorityBadge = (priority: TrafficPriority, hasSpeedCap: boolean) => {
    if (priority === 'high') {
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full border border-amber-500/40 bg-amber-500/15 text-amber-500 text-[10px] font-bold">
          <ArrowUp className="w-2.5 h-2.5 shrink-0" />
          <span>{t.priorityHighLabel}</span>
        </span>
      );
    }
    if (priority === 'low') {
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full border border-slate-500/35 bg-slate-500/10 text-[var(--muted-text)] text-[10px] font-bold">
          <ArrowDown className="w-2.5 h-2.5 shrink-0" />
          <span>{t.priorityLowLabel}</span>
        </span>
      );
    }
    if (!hasSpeedCap) return null;
    return (
      <span className="inline-flex items-center px-2 py-0.5 rounded-full border border-[var(--surface-border)] text-[var(--muted-text)] text-[10px] font-semibold">
        {t.priorityNormalLabel}
      </span>
    );
  };

  if (families.length === 0) {
    return (
      <div className="rounded-2xl border border-dashed border-[var(--surface-border)] bg-[var(--surface-card)] p-8 text-center text-sm text-[var(--muted-text)]">
        {t.noAppsMatch}
      </div>
    );
  }

  return (
    <>
      <div className="rounded-2xl border border-[var(--surface-border)] bg-[var(--surface-card)] shadow-sm overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-start">
            <thead>
              <tr className="border-b border-[var(--surface-border)] bg-slate-500/5 text-[11px] font-bold uppercase tracking-wider text-[var(--muted-text)]">
                <th className="py-3 px-3.5 text-start min-w-[215px]">{t.colApplication}</th>
                <th className="py-3 px-3 text-start min-w-[140px]">{t.colRule}</th>
                <th className="py-3 px-3 text-start min-w-[135px]">{t.colSpeedLimit}</th>
                <th className="py-3 px-3 text-start min-w-[115px]">{t.colLiveSpeed}</th>
                <th className="py-3 px-3.5 text-start min-w-[125px]">{t.colNetworkData}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--surface-border)] text-xs">
              {families.map((fam) => {
                const isExpanded = Boolean(expandedFamilies[fam.id]);
                const famRunning = fam.executables.some((e) => e.is_running);

                let famUpBps = 0;
                let famDownBps = 0;
                let famNetBytes = 0;
                let famTotalBytes = 0;
                let famBlockedAttemptBytes = 0;
                let famPeriodDl = 0;
                let famPeriodUl = 0;
                for (const exe of fam.executables) {
                  const st =
                    statsByAppId.get(exe.id) ??
                    statsByPath.get(exe.exe_path.trim().toLowerCase());
                  if (st) {
                    famUpBps += st.upload_bps;
                    famDownBps += st.download_bps;
                    famNetBytes += st.upload_bytes_active_network + st.download_bytes_active_network;
                    famTotalBytes += st.upload_bytes_total + st.download_bytes_total;
                    famBlockedAttemptBytes += st.blocked_attempt_bytes ?? 0;
                  }
                  if (periodActive && periodUsageByApp) {
                    const p = periodUsageByApp.get(exe.id);
                    if (p) {
                      famPeriodDl += p.download_bytes;
                      famPeriodUl += p.upload_bytes;
                    }
                  }
                }

                const orderedExes = normQuery
                  ? [...fam.executables].sort((a, b) => {
                      const am = matchesSearchText(normQuery, a.name, a.exe_path, a.publisher) ? 1 : 0;
                      const bm = matchesSearchText(normQuery, b.name, b.exe_path, b.publisher) ? 1 : 0;
                      return bm - am;
                    })
                  : fam.executables;

                const rawRuntimes = fam.scoped_runtimes ?? [];
                const orderedRuntimes = normQuery
                  ? [...rawRuntimes].sort((a, b) => {
                      const am = matchesSearchText(normQuery, a.name, a.exe_path) ? 1 : 0;
                      const bm = matchesSearchText(normQuery, b.name, b.exe_path) ? 1 : 0;
                      return bm - am;
                    })
                  : rawRuntimes;

                const CollapseChevron = isExpanded
                  ? ChevronDown
                  : isRtl
                    ? ChevronLeft
                    : ChevronRight;

                return (
                  <React.Fragment key={fam.id}>
                    <tr className="hover:bg-slate-500/5 transition-colors">
                      {/* Application Family Name + Publisher + Path */}
                      <td className="py-3 px-4">
                        <div className="flex items-center gap-2.5 min-w-0">
                          <button
                            type="button"
                            onClick={() => onToggleExpand(fam.id)}
                            className="p-1 rounded-lg text-[var(--muted-text)] hover:text-[var(--foreground)] hover:bg-slate-500/10 shrink-0"
                            aria-label="Toggle family"
                          >
                            <CollapseChevron className="w-4 h-4" />
                          </button>

                          {renderIcon(fam.icon_base64, fam.name)}

                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-1.5 flex-wrap">
                              <span className="font-bold text-sm text-[var(--foreground)] truncate max-w-[200px]">
                                {fam.name}
                              </span>
                              {fam.publisher_verified ? (
                                <span title={t.verifiedPublisher}>
                                  <BadgeCheck className="w-3.5 h-3.5 text-sky-500 shrink-0" />
                                </span>
                              ) : null}
                              {fam.is_system_group && (
                                <Badge variant="info" className="text-[10px]">
                                  <ShieldCheck className="w-3 h-3" />
                                  {t.systemGroupBadge}
                                </Badge>
                              )}
                              <Badge variant="neutral" className="text-[10px]">
                                <FolderTree className="w-3 h-3" />
                                {fam.executables.length} {t.membersCount}
                              </Badge>
                              {famRunning && (
                                <Badge variant="success" className="text-[10px]">
                                  {t.runningPids}
                                </Badge>
                              )}
                            </div>
                            <p
                              dir="ltr"
                              title={fam.install_root}
                              className="text-[11px] text-[var(--muted-text)] truncate max-w-[230px] xl:max-w-[300px] font-mono mt-0.5"
                            >
                              {fam.publisher ? `${fam.publisher} • ` : ''}
                              {fam.install_root}
                            </p>
                          </div>
                        </div>
                      </td>

                      {/* Modern Pill Allow / Block Switch */}
                      <td className="py-3 px-3">
                        <div className="inline-flex items-center gap-2.5">
                          <Switch
                            checked={fam.action === 'allow'}
                            disabled={busy}
                            activeColor="#10B981"
                            ariaLabel={`${fam.name} ${fam.action}`}
                            onChange={(allow) =>
                              onSetFamilyRule(fam.id, allow ? 'allow' : 'block')
                            }
                          />
                          <Badge variant={fam.action === 'allow' ? 'success' : 'danger'}>
                            {fam.action === 'allow' ? t.allow : t.block}
                          </Badge>
                        </div>
                      </td>

                      {/* Family Speed Limiter + Priority + Inspect */}
                      <td className="py-3 px-3">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() =>
                              setLimitEdit({
                                target: { scope: 'family', id: fam.id },
                                title: fam.name,
                                limit: fam.speed_limit,
                              })
                            }
                            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-xl border text-[11px] font-mono font-semibold transition-colors ${
                              fam.speed_limit.download_kbps ||
                              fam.speed_limit.upload_kbps ||
                              fam.speed_limit.priority !== 'normal'
                                ? 'border-[var(--primary-color)]/40 bg-[var(--primary-soft)] text-[var(--primary-color)]'
                                : 'border-[var(--surface-border)] text-[var(--muted-text)] hover:text-[var(--foreground)] hover:bg-slate-500/10'
                            }`}
                          >
                            <Gauge className="w-3.5 h-3.5 shrink-0" />
                            <span>{formatCapBadge(fam.speed_limit)}</span>
                          </button>
                          {renderPriorityBadge(
                            fam.speed_limit.priority,
                            Boolean(fam.speed_limit.download_kbps || fam.speed_limit.upload_kbps)
                          )}
                          {onInspectFamily && (
                            <button
                              type="button"
                              onClick={() => onInspectFamily(fam)}
                              title={t.inspectAppBtn}
                              className="inline-flex items-center gap-1 px-2 py-1 rounded-xl border border-[var(--surface-border)] text-[11px] font-semibold text-[var(--muted-text)] hover:text-[var(--primary-color)] hover:bg-slate-500/10 transition-colors"
                            >
                              <BarChart2 className="w-3.5 h-3.5 shrink-0" />
                              <span>{t.inspectAppBtn}</span>
                            </button>
                          )}
                        </div>
                      </td>

                      {/* Live UL / DL */}
                      <td className="py-3 px-3">
                        <div dir="ltr" className="flex flex-col gap-0.5 font-mono text-[11px]">
                          <span className="inline-flex items-center gap-1 text-emerald-500 font-semibold">
                            <ArrowDown className="w-3 h-3" />
                            {formatSpeedBps(famDownBps)}
                          </span>
                          <span className="inline-flex items-center gap-1 text-orange-500 font-semibold">
                            <ArrowUp className="w-3 h-3" />
                            {formatSpeedBps(famUpBps)}
                          </span>
                        </div>
                      </td>

                      {/* Active Network & Period / Overall Consumed Data */}
                      <td className="py-3 px-4">
                        {periodActive ? (
                          <div dir="ltr" className="flex flex-col gap-0.5 font-mono text-[11px]">
                            <span className="text-emerald-500 font-bold">
                              ↓ {formatBytes(famPeriodDl)}
                            </span>
                            <span className="text-orange-500 font-bold">
                              ↑ {formatBytes(famPeriodUl)}
                            </span>
                            <span className="text-[10px] text-[var(--muted-text)]">
                              Σ {formatBytes(famPeriodDl + famPeriodUl)}
                            </span>
                          </div>
                        ) : (
                          <div dir="ltr" className="flex flex-col gap-0.5 font-mono text-[11px]">
                            <span className="font-bold text-[var(--foreground)]">
                              {formatBytes(famNetBytes)}
                            </span>
                            <span className="text-[var(--muted-text)]">
                              Σ {formatBytes(famTotalBytes)}
                            </span>
                            {famBlockedAttemptBytes > 0 && (
                              <span className="text-[10px] text-rose-500/80">
                                {t.blockedAttemptsLabel}: {formatBytes(famBlockedAttemptBytes)}
                              </span>
                            )}
                          </div>
                        )}
                      </td>
                    </tr>

                    {/* Expanded Executables Tree Rows */}
                    {isExpanded &&
                      orderedExes.map((exe: AppExecutable) => {
                        const st =
                          statsByAppId.get(exe.id) ??
                          statsByPath.get(exe.exe_path.trim().toLowerCase());
                        const isMatchedExe = matchesSearchText(
                          normQuery,
                          exe.name,
                          exe.exe_path,
                          exe.publisher
                        );
                        const effective = resolveEffectiveAction(fam, exe);
                        const hasParentInFamily = Boolean(
                          exe.parent_exe_id &&
                            fam.executables.some((item) => item.id === exe.parent_exe_id)
                        );
                        const activeLimit =
                          exe.speed_limit.download_kbps ||
                          exe.speed_limit.upload_kbps ||
                          exe.speed_limit.priority !== 'normal'
                            ? exe.speed_limit
                            : fam.speed_limit;

                        return (
                          <tr
                            key={exe.id}
                            className={`transition-colors ${
                              isMatchedExe
                                ? 'bg-[var(--primary-soft)]/25 ring-1 ring-inset ring-[var(--primary-color)]/50 hover:bg-[var(--primary-soft)]/35'
                                : 'bg-slate-500/[0.03] hover:bg-slate-500/[0.07]'
                            }`}
                          >
                            <td className="py-2.5 px-4">
                              <div
                                className={`flex items-start gap-2 border-s-2 border-[var(--primary-color)]/35 ms-3 min-w-0 ${
                                  hasParentInFamily ? 'ps-10' : 'ps-6'
                                }`}
                              >
                                <Cpu className="w-4 h-4 text-[var(--muted-text)] mt-0.5 shrink-0" />
                                <div className="min-w-0 flex-1">
                                  <div className="flex items-center gap-1.5 flex-wrap">
                                    <span className="font-semibold text-[var(--foreground)] truncate max-w-[190px]">
                                      {exe.name}
                                    </span>
                                    <Badge variant="neutral" className="text-[10px]">
                                      {reasonLabel(exe.grouping_reason)}
                                    </Badge>
                                    {exe.is_system_critical && (
                                      <Badge variant="info" className="text-[10px]">
                                        <ShieldCheck className="w-3 h-3" />
                                        {t.systemCritical}
                                      </Badge>
                                    )}
                                    {exe.partial_guardrail_note && (
                                      <Badge
                                        variant="info"
                                        className="text-[10px]"
                                        title={exe.partial_guardrail_note}
                                      >
                                        <ShieldCheck className="w-3 h-3" />
                                        {t.partialGuardrailBadge}
                                      </Badge>
                                    )}
                                    {exe.is_windows_update_component && (
                                      <Badge variant="warning" className="text-[10px]">
                                        <ShieldAlert className="w-3 h-3" />
                                        {t.wuComponent}
                                      </Badge>
                                    )}
                                  </div>
                                  <p
                                    dir="ltr"
                                    title={exe.exe_path}
                                    className="text-[11px] text-[var(--muted-text)] font-mono truncate max-w-[270px] mt-0.5"
                                  >
                                    {exe.exe_path}
                                  </p>
                                </div>
                              </div>
                            </td>

                            {/* 3-State Segmented Rule: Inherit / Allow / Block */}
                            <td className="py-2.5 px-3">
                              <div className="flex flex-col gap-1 items-start">
                                <div className="inline-flex items-center rounded-xl border border-[var(--surface-border)] bg-slate-500/5 p-0.5">
                                  {(
                                    [
                                      ['inherit', t.inherit, 'bg-[var(--primary-color)] text-white'],
                                      ['allow', t.allow, 'bg-emerald-600 text-white'],
                                      ['block', t.block, 'bg-rose-600 text-white'],
                                    ] as const
                                  ).map(([act, lbl, activeCls]) => (
                                    <button
                                      key={act}
                                      type="button"
                                      disabled={busy}
                                      onClick={() => onSetExecutableRule(exe.id, act)}
                                      className={`px-2 py-0.5 rounded-lg text-[11px] font-bold transition-all ${
                                        exe.action === act
                                          ? activeCls
                                          : 'text-[var(--muted-text)] hover:text-[var(--foreground)]'
                                      }`}
                                    >
                                      {lbl}
                                    </button>
                                  ))}
                                </div>
                                {exe.action === 'inherit' && (
                                  <span
                                    className={`text-[10px] font-semibold ${
                                      effective === 'allow' ? 'text-emerald-500' : 'text-rose-500'
                                    }`}
                                  >
                                    {effective === 'allow' ? t.effectiveAllow : t.effectiveBlock}
                                  </span>
                                )}
                              </div>
                            </td>

                            <td className="py-2.5 px-3">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <button
                                  type="button"
                                  onClick={() =>
                                    setLimitEdit({
                                      target: { scope: 'executable', id: exe.id },
                                      title: exe.name,
                                      limit: exe.speed_limit,
                                    })
                                  }
                                  className="inline-flex items-center gap-1 px-2 py-1 rounded-lg border border-[var(--surface-border)] text-[11px] font-mono text-[var(--muted-text)] hover:text-[var(--foreground)] hover:bg-slate-500/10"
                                >
                                  <Gauge className="w-3 h-3" />
                                  <span>{formatCapBadge(activeLimit)}</span>
                                </button>
                                {renderPriorityBadge(
                                  activeLimit.priority,
                                  Boolean(activeLimit.download_kbps || activeLimit.upload_kbps)
                                )}
                              </div>
                            </td>

                            <td className="py-2.5 px-3">
                              <div dir="ltr" className="flex flex-col gap-0.5 font-mono text-[11px]">
                                <span className="text-emerald-500 font-semibold">
                                  ↓ {formatSpeedBps(st?.download_bps ?? 0)}
                                </span>
                                <span className="text-orange-500 font-semibold">
                                  ↑ {formatSpeedBps(st?.upload_bps ?? 0)}
                                </span>
                              </div>
                            </td>

                            <td className="py-2.5 px-4">
                              {periodActive ? (
                                <div dir="ltr" className="flex flex-col gap-0.5 font-mono text-[11px]">
                                  <span className="text-emerald-500 font-semibold">
                                    ↓ {formatBytes(periodUsageByApp?.get(exe.id)?.download_bytes ?? 0)}
                                  </span>
                                  <span className="text-orange-500 font-semibold">
                                    ↑ {formatBytes(periodUsageByApp?.get(exe.id)?.upload_bytes ?? 0)}
                                  </span>
                                </div>
                              ) : (
                                <div dir="ltr" className="flex flex-col gap-0.5 font-mono text-[11px]">
                                  <span>
                                    {formatBytes(
                                      (st?.upload_bytes_active_network ?? 0) +
                                        (st?.download_bytes_active_network ?? 0)
                                    )}
                                  </span>
                                  <span className="text-[var(--muted-text)]">
                                    Σ{' '}
                                    {formatBytes(
                                      (st?.upload_bytes_total ?? 0) +
                                        (st?.download_bytes_total ?? 0)
                                    )}
                                  </span>
                                  {(st?.blocked_attempt_bytes ?? 0) > 0 && (
                                    <span className="text-[10px] text-rose-500/80">
                                      {t.blockedAttemptsLabel}:{' '}
                                      {formatBytes(st?.blocked_attempt_bytes ?? 0)}
                                    </span>
                                  )}
                                </div>
                              )}
                            </td>
                          </tr>
                        );
                      })}

                    {/* Scoped Shared Runtime Rows under Parent Family */}
                    {isExpanded &&
                      orderedRuntimes.map((rt) => {
                        const rtStats =
                          statsByAppId.get(rt.runtime_exe_id) ??
                          statsByPath.get(rt.exe_path.trim().toLowerCase());
                        const isMatchedRt = matchesSearchText(normQuery, rt.name, rt.exe_path);
                        const standaloneAllowed = rt.standalone_action === 'allow';
                        const pidText =
                          rt.active_pids.length > 0
                            ? `${rt.active_pids.slice(0, 3).join(', ')}${
                                rt.parent_pids.length > 0 ? ` ← ${rt.parent_pids[0]}` : ''
                              }`
                            : '';

                        return (
                          <tr
                            key={`rt-${fam.id}-${rt.runtime_exe_id}`}
                            className={`transition-colors ${
                              isMatchedRt
                                ? 'bg-[var(--primary-soft)]/25 ring-1 ring-inset ring-[var(--primary-color)]/50 hover:bg-[var(--primary-soft)]/35'
                                : 'bg-slate-500/[0.02] hover:bg-slate-500/[0.06]'
                            }`}
                          >
                            <td className="py-2.5 px-4">
                              <div className="flex items-start gap-2 border-s-2 border-amber-500/45 ms-3 ps-6 min-w-0">
                                <Terminal className="w-4 h-4 text-amber-500 mt-0.5 shrink-0" />
                                <div className="min-w-0 flex-1">
                                  <div className="flex items-center gap-1.5 flex-wrap">
                                    <span className="font-semibold text-[var(--foreground)] truncate max-w-[180px]">
                                      {rt.name}
                                    </span>
                                    <Badge variant="info" className="text-[10px]">
                                      {t.scopedRuntimeBadge}
                                    </Badge>
                                    {rt.inherited_from_parent ? (
                                      <Badge variant="success" className="text-[10px]">
                                        {t.inheritedScopedSession}
                                      </Badge>
                                    ) : (
                                      <Badge
                                        variant={standaloneAllowed ? 'success' : 'danger'}
                                        className="text-[10px]"
                                      >
                                        {standaloneAllowed ? t.effectiveAllow : t.effectiveBlock}
                                      </Badge>
                                    )}
                                    {rt.pid_conflict_with_blocked_parent && (
                                      <Badge variant="warning" className="text-[10px]">
                                        <AlertTriangle className="w-3 h-3" />
                                        {t.runtimeConflictBadge}
                                      </Badge>
                                    )}
                                    {pidText && (
                                      <span
                                        dir="ltr"
                                        className="text-[10px] font-mono text-[var(--muted-text)]"
                                      >
                                        PID {pidText}
                                      </span>
                                    )}
                                  </div>
                                  <p
                                    dir="ltr"
                                    title={rt.exe_path}
                                    className="text-[11px] text-[var(--muted-text)] font-mono truncate max-w-[270px] mt-0.5"
                                  >
                                    {rt.exe_path}
                                  </p>
                                </div>
                              </div>
                            </td>

                            {/* Quick Standalone Rule Toggle + Jump Shortcut */}
                            <td className="py-2.5 px-3">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <div className="inline-flex items-center rounded-xl border border-[var(--surface-border)] bg-slate-500/5 p-0.5">
                                  {(
                                    [
                                      ['allow', t.allow, 'bg-emerald-600 text-white'],
                                      ['block', t.block, 'bg-rose-600 text-white'],
                                    ] as const
                                  ).map(([act, lbl, activeCls]) => (
                                    <button
                                      key={act}
                                      type="button"
                                      disabled={busy}
                                      onClick={() => onSetExecutableRule(rt.runtime_exe_id, act)}
                                      className={`px-2 py-0.5 rounded-lg text-[11px] font-bold transition-all ${
                                        rt.standalone_action === act
                                          ? activeCls
                                          : 'text-[var(--muted-text)] hover:text-[var(--foreground)]'
                                      }`}
                                    >
                                      {lbl}
                                    </button>
                                  ))}
                                </div>
                                {onJumpToStandalone && (
                                  <button
                                    type="button"
                                    onClick={() => onJumpToStandalone(rt.name)}
                                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded-lg border border-[var(--surface-border)] text-[10px] font-semibold text-[var(--muted-text)] hover:text-[var(--primary-color)] hover:bg-slate-500/10"
                                  >
                                    <ExternalLink className="w-3 h-3" />
                                    <span>{t.standaloneRuleLabel}</span>
                                  </button>
                                )}
                              </div>
                            </td>

                            <td className="py-2.5 px-3">
                              <span className="text-[11px] text-[var(--muted-text)]">—</span>
                            </td>

                            <td className="py-2.5 px-3">
                              <div dir="ltr" className="flex flex-col gap-0.5 font-mono text-[11px]">
                                <span className="text-emerald-500 font-semibold">
                                  ↓ {formatSpeedBps(rtStats?.download_bps ?? 0)}
                                </span>
                                <span className="text-orange-500 font-semibold">
                                  ↑ {formatSpeedBps(rtStats?.upload_bps ?? 0)}
                                </span>
                              </div>
                            </td>

                            <td className="py-2.5 px-4">
                              <div dir="ltr" className="flex flex-col gap-0.5 font-mono text-[11px]">
                                <span>
                                  {formatBytes(
                                    (rtStats?.upload_bytes_active_network ?? 0) +
                                      (rtStats?.download_bytes_active_network ?? 0)
                                  )}
                                </span>
                                <span className="text-[var(--muted-text)]">
                                  Σ{' '}
                                  {formatBytes(
                                    (rtStats?.upload_bytes_total ?? 0) +
                                      (rtStats?.download_bytes_total ?? 0)
                                  )}
                                </span>
                              </div>
                            </td>
                          </tr>
                        );
                      })}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {limitEdit && (
        <SpeedLimitEditorModal
          open={true}
          title={limitEdit.title}
          initialRule={limitEdit.limit}
          busy={busy}
          onClose={() => setLimitEdit(null)}
          onSave={(rule) => {
            onSetSpeedLimit(limitEdit.target, rule);
            setLimitEdit(null);
          }}
        />
      )}
    </>
  );
};
