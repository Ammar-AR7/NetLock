import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useShallow } from 'zustand/react/shallow';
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
import { useLazyAppIcon } from '@/core/query/useNetLockData';
import { selectAppTrafficStats, useTelemetryStore } from '@/core/store/useTelemetryStore';
import { formatBytes, formatIconSrc, formatSpeedBps } from '@/core/utils/format';
import {
  type AppExecutable,
  type AppFamily,
  type AppGroupingReason,
  type AppPeriodUsage,
  type AppTrafficStats,
  type RuleAction,
  type ScopedRuntimeUsage,
  type SpeedLimitRule,
  type SpeedLimitTarget,
  type TrafficPriority,
  resolveEffectiveAction,
} from '@/types/ipc';
import { SpeedLimitEditorModal } from './SpeedLimitPopover';

const INITIAL_VISIBLE_FAMILIES = 40;
const VISIBLE_BATCH_SIZE = 40;

interface AppTreeTableProps {
  families: AppFamily[];
  trafficStats?: AppTrafficStats[];
  periodUsageByApp?: Map<string, AppPeriodUsage>;
  periodActive?: boolean;
  searchQuery?: string;
  expandedFamilies: Record<string, boolean>;
  onToggleExpand: (familyId: string) => void;
  onSetFamilyRule: (familyId: string, action: RuleAction, skipCritical?: boolean) => void;
  onSetExecutableRule: (exeId: string, action: RuleAction) => void;
  onSetSpeedLimit: (target: SpeedLimitTarget, limit: SpeedLimitRule) => void;
  onInspectFamily?: (family: AppFamily) => void;
  onJumpToStandalone?: (runtimeName: string) => void;
  busy?: boolean;
}

interface LimitEditState {
  target: SpeedLimitTarget;
  title: string;
  limit: SpeedLimitRule;
}

interface FallbackStatsIndex {
  byId: Map<string, AppTrafficStats>;
  byPath: Map<string, AppTrafficStats>;
}

function matchesSearchText(q: string, ...fields: Array<string | null | undefined>): boolean {
  if (!q) return false;
  return fields.some((f) => (f ? f.toLowerCase().includes(q) : false));
}

function isTokenBoundaryChar(ch: string | undefined): boolean {
  return (
    ch === undefined ||
    ch === ' ' ||
    ch === '\t' ||
    ch === '\\' ||
    ch === '/' ||
    ch === '.' ||
    ch === '-' ||
    ch === '_' ||
    ch === '(' ||
    ch === '['
  );
}

function hasTokenPrefixMatch(text: string, q: string): boolean {
  let idx = text.indexOf(q);
  while (idx !== -1) {
    if (isTokenBoundaryChar(idx === 0 ? undefined : text[idx - 1])) {
      return true;
    }
    idx = text.indexOf(q, idx + 1);
  }
  return false;
}

export function scoreSearchMatch(
  q: string,
  name: string,
  exePath?: string | null,
  publisher?: string | null
): number {
  if (!q) return 0;
  const n = name.trim().toLowerCase();
  const baseName = exePath
    ? exePath.trim().toLowerCase().split(/[\\/]/).pop() ?? ''
    : '';
  const stem = baseName.endsWith('.exe') ? baseName.slice(0, -4) : baseName;

  if (n === q || baseName === q || stem === q) return 100;
  if (n.startsWith(q) || stem.startsWith(q)) return 85;
  if (hasTokenPrefixMatch(n, q) || hasTokenPrefixMatch(baseName, q)) return 70;
  if (n.includes(q)) return 45;
  if (exePath && exePath.toLowerCase().includes(q)) return 25;
  if (publisher && publisher.toLowerCase().includes(q)) return 10;
  return 0;
}

function mergeIntoFallbackMap(
  map: Map<string, AppTrafficStats>,
  key: string,
  s: AppTrafficStats
): void {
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
    const mergedBlocked = (prev.blocked_attempt_bytes ?? 0) + (s.blocked_attempt_bytes ?? 0);
    if (mergedBlocked > 0 || prev.blocked_attempt_bytes !== undefined || s.blocked_attempt_bytes !== undefined) {
      prev.blocked_attempt_bytes = mergedBlocked;
    }
  }
}

function formatCapBadge(rule: SpeedLimitRule, unlimitedLabel: string): string {
  const dl = rule.download_kbps ? `↓${rule.download_kbps}` : '';
  const ul = rule.upload_kbps ? `↑${rule.upload_kbps}` : '';
  if (!dl && !ul) return unlimitedLabel;
  return `${[dl, ul].filter(Boolean).join(' ')} KB/s`;
}

// Shared single IntersectionObserver across all visible icon slots to keep overhead O(1).
const iconVisibilityCallbacks = new WeakMap<Element, () => void>();
let sharedIconObserver: IntersectionObserver | null = null;

function getSharedIconObserver(): IntersectionObserver | null {
  if (typeof window === 'undefined' || typeof IntersectionObserver === 'undefined') {
    return null;
  }
  if (!sharedIconObserver) {
    sharedIconObserver = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) {
            const cb = iconVisibilityCallbacks.get(entry.target);
            if (cb) {
              cb();
              sharedIconObserver?.unobserve(entry.target);
              iconVisibilityCallbacks.delete(entry.target);
            }
          }
        }
      },
      { rootMargin: '200px 0px' }
    );
  }
  return sharedIconObserver;
}

const LazyFamilyIcon: React.FC<{
  appId: string;
  initialIcon: string | null;
  name: string;
}> = React.memo(({ appId, initialIcon, name }) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [inView, setInView] = useState(
    () => typeof IntersectionObserver === 'undefined' || Boolean(initialIcon?.trim())
  );

  useEffect(() => {
    if (inView || initialIcon?.trim()) return;
    const el = containerRef.current;
    const observer = getSharedIconObserver();
    if (!el || !observer) {
      setInView(true);
      return;
    }
    iconVisibilityCallbacks.set(el, () => setInView(true));
    observer.observe(el);
    return () => {
      observer.unobserve(el);
      iconVisibilityCallbacks.delete(el);
    };
  }, [inView, initialIcon]);

  const iconB64 = useLazyAppIcon(appId, initialIcon, inView);
  const src = formatIconSrc(iconB64);

  return (
    <div ref={containerRef} className="shrink-0">
      {src ? (
        <img
          src={src}
          alt={name}
          loading="lazy"
          decoding="async"
          className="w-8 h-8 rounded-lg object-contain bg-slate-500/10 p-0.5 shrink-0"
        />
      ) : (
        <div className="w-8 h-8 rounded-lg bg-[var(--primary-soft)] text-[var(--primary-color)] flex items-center justify-center text-xs font-black shrink-0">
          {name.trim().charAt(0).toUpperCase() || 'A'}
        </div>
      )}
    </div>
  );
});
LazyFamilyIcon.displayName = 'LazyFamilyIcon';

const PriorityBadge: React.FC<{
  priority: TrafficPriority;
  hasSpeedCap: boolean;
}> = React.memo(({ priority, hasSpeedCap }) => {
  const { t } = useTranslation();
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
});
PriorityBadge.displayName = 'PriorityBadge';

const FamilyLiveSpeedCell: React.FC<{
  executables: AppExecutable[];
  fallback: FallbackStatsIndex;
}> = React.memo(({ executables, fallback }) => {
  const rates = useTelemetryStore(
    useShallow((s) => {
      const useLive = s.apps.length > 0;
      let upBps = 0;
      let downBps = 0;
      for (const exe of executables) {
        const pathKey = exe.exe_path.trim().toLowerCase();
        const st = useLive
          ? selectAppTrafficStats(s, exe.id, pathKey)
          : (fallback.byId.get(exe.id) ?? fallback.byPath.get(pathKey));
        if (st) {
          upBps += st.upload_bps;
          downBps += st.download_bps;
        }
      }
      return { upBps, downBps };
    })
  );

  return (
    <div dir="ltr" className="flex flex-col gap-0.5 font-mono text-[11px]">
      <span className="inline-flex items-center gap-1 text-emerald-500 font-semibold">
        <ArrowDown className="w-3 h-3" />
        {formatSpeedBps(rates.downBps)}
      </span>
      <span className="inline-flex items-center gap-1 text-orange-500 font-semibold">
        <ArrowUp className="w-3 h-3" />
        {formatSpeedBps(rates.upBps)}
      </span>
    </div>
  );
});
FamilyLiveSpeedCell.displayName = 'FamilyLiveSpeedCell';

const FamilyDataCell: React.FC<{
  executables: AppExecutable[];
  fallback: FallbackStatsIndex;
  periodActive: boolean;
  periodUsageByApp?: Map<string, AppPeriodUsage>;
}> = React.memo(({ executables, fallback, periodActive, periodUsageByApp }) => {
  const { t } = useTranslation();
  const totals = useTelemetryStore(
    useShallow((s) => {
      if (periodActive) {
        return { netBytes: 0, totalBytes: 0, blockedAttemptBytes: 0 };
      }
      const useLive = s.apps.length > 0;
      let netBytes = 0;
      let totalBytes = 0;
      let blockedAttemptBytes = 0;
      for (const exe of executables) {
        const pathKey = exe.exe_path.trim().toLowerCase();
        const st = useLive
          ? selectAppTrafficStats(s, exe.id, pathKey)
          : (fallback.byId.get(exe.id) ?? fallback.byPath.get(pathKey));
        if (st) {
          netBytes += st.upload_bytes_active_network + st.download_bytes_active_network;
          totalBytes += st.upload_bytes_total + st.download_bytes_total;
          blockedAttemptBytes += st.blocked_attempt_bytes ?? 0;
        }
      }
      return { netBytes, totalBytes, blockedAttemptBytes };
    })
  );

  if (periodActive) {
    let famPeriodDl = 0;
    let famPeriodUl = 0;
    if (periodUsageByApp) {
      for (const exe of executables) {
        const p = periodUsageByApp.get(exe.id);
        if (p) {
          famPeriodDl += p.download_bytes;
          famPeriodUl += p.upload_bytes;
        }
      }
    }
    return (
      <div dir="ltr" className="flex flex-col gap-0.5 font-mono text-[11px]">
        <span className="text-emerald-500 font-bold">↓ {formatBytes(famPeriodDl)}</span>
        <span className="text-orange-500 font-bold">↑ {formatBytes(famPeriodUl)}</span>
        <span className="text-[10px] text-[var(--muted-text)]">
          Σ {formatBytes(famPeriodDl + famPeriodUl)}
        </span>
      </div>
    );
  }

  return (
    <div dir="ltr" className="flex flex-col gap-0.5 font-mono text-[11px]">
      <span className="font-bold text-[var(--foreground)]">{formatBytes(totals.netBytes)}</span>
      <span className="text-[var(--muted-text)]">Σ {formatBytes(totals.totalBytes)}</span>
      {totals.blockedAttemptBytes > 0 && (
        <span className="text-[10px] text-rose-500/80">
          {t.blockedAttemptsLabel}: {formatBytes(totals.blockedAttemptBytes)}
        </span>
      )}
    </div>
  );
});
FamilyDataCell.displayName = 'FamilyDataCell';

const SingleLiveSpeedCell: React.FC<{
  appId: string;
  exePathLower: string;
  fallback: FallbackStatsIndex;
}> = React.memo(({ appId, exePathLower, fallback }) => {
  const rates = useTelemetryStore(
    useShallow((s) => {
      const st =
        s.apps.length > 0
          ? selectAppTrafficStats(s, appId, exePathLower)
          : (fallback.byId.get(appId) ?? fallback.byPath.get(exePathLower));
      return {
        downBps: st?.download_bps ?? 0,
        upBps: st?.upload_bps ?? 0,
      };
    })
  );

  return (
    <div dir="ltr" className="flex flex-col gap-0.5 font-mono text-[11px]">
      <span className="text-emerald-500 font-semibold">↓ {formatSpeedBps(rates.downBps)}</span>
      <span className="text-orange-500 font-semibold">↑ {formatSpeedBps(rates.upBps)}</span>
    </div>
  );
});
SingleLiveSpeedCell.displayName = 'SingleLiveSpeedCell';

const SingleDataCell: React.FC<{
  appId: string;
  exePathLower: string;
  fallback: FallbackStatsIndex;
  periodActive: boolean;
  periodUsage?: AppPeriodUsage;
}> = React.memo(({ appId, exePathLower, fallback, periodActive, periodUsage }) => {
  const { t } = useTranslation();
  const totals = useTelemetryStore(
    useShallow((s) => {
      if (periodActive) {
        return { netBytes: 0, totalBytes: 0, blockedAttemptBytes: 0 };
      }
      const st =
        s.apps.length > 0
          ? selectAppTrafficStats(s, appId, exePathLower)
          : (fallback.byId.get(appId) ?? fallback.byPath.get(exePathLower));
      return {
        netBytes: (st?.upload_bytes_active_network ?? 0) + (st?.download_bytes_active_network ?? 0),
        totalBytes: (st?.upload_bytes_total ?? 0) + (st?.download_bytes_total ?? 0),
        blockedAttemptBytes: st?.blocked_attempt_bytes ?? 0,
      };
    })
  );

  if (periodActive) {
    const dl = periodUsage?.download_bytes ?? 0;
    const ul = periodUsage?.upload_bytes ?? 0;
    return (
      <div dir="ltr" className="flex flex-col gap-0.5 font-mono text-[11px]">
        <span className="text-emerald-500 font-semibold">↓ {formatBytes(dl)}</span>
        <span className="text-orange-500 font-semibold">↑ {formatBytes(ul)}</span>
        <span className="text-[10px] text-[var(--muted-text)]">Σ {formatBytes(dl + ul)}</span>
      </div>
    );
  }

  return (
    <div dir="ltr" className="flex flex-col gap-0.5 font-mono text-[11px]">
      <span>{formatBytes(totals.netBytes)}</span>
      <span className="text-[var(--muted-text)]">Σ {formatBytes(totals.totalBytes)}</span>
      {totals.blockedAttemptBytes > 0 && (
        <span className="text-[10px] text-rose-500/80">
          {t.blockedAttemptsLabel}: {formatBytes(totals.blockedAttemptBytes)}
        </span>
      )}
    </div>
  );
});
SingleDataCell.displayName = 'SingleDataCell';

interface ExecutableRowProps {
  fam: AppFamily;
  exe: AppExecutable;
  isMatched: boolean;
  hasParentInFamily: boolean;
  fallback: FallbackStatsIndex;
  periodActive: boolean;
  periodUsage?: AppPeriodUsage;
  busy: boolean;
  onSetExecutableRule: (exeId: string, action: RuleAction) => void;
  onEditLimit: (target: SpeedLimitTarget, title: string, limit: SpeedLimitRule) => void;
}

const ExecutableRow: React.FC<ExecutableRowProps> = React.memo(
  ({
    fam,
    exe,
    isMatched,
    hasParentInFamily,
    fallback,
    periodActive,
    periodUsage,
    busy,
    onSetExecutableRule,
    onEditLimit,
  }) => {
    const { t } = useTranslation();
    const effective = resolveEffectiveAction(fam, exe);
    const exePathLower = exe.exe_path.trim().toLowerCase();
    const activeLimit =
      exe.speed_limit.download_kbps ||
      exe.speed_limit.upload_kbps ||
      exe.speed_limit.priority !== 'normal'
        ? exe.speed_limit
        : fam.speed_limit;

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

    return (
      <tr
        className={`transition-colors ${
          isMatched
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
                className="text-[11px] text-[var(--muted-text)] font-mono truncate max-w-[270px] mt-0.5 select-text"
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
                  ['inherit', t.inherit, 'bg-[var(--primary-color)] text-[var(--color-primary-foreground)]'],
                  ['allow', t.allow, 'bg-emerald-600 text-white'],
                  ['block', t.block, 'bg-rose-600 text-white'],
                ] as const
              ).map(([act, lbl, activeCls]) => (
                <button
                  key={act}
                  type="button"
                  aria-pressed={exe.action === act}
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
                onEditLimit({ scope: 'executable', id: exe.id }, exe.name, exe.speed_limit)
              }
              className="inline-flex items-center gap-1 px-2 py-1 rounded-lg border border-[var(--surface-border)] text-[11px] font-mono text-[var(--muted-text)] hover:text-[var(--foreground)] hover:bg-slate-500/10"
            >
              <Gauge className="w-3 h-3" />
              <span>{formatCapBadge(activeLimit, t.unlimited)}</span>
            </button>
            <PriorityBadge
              priority={activeLimit.priority}
              hasSpeedCap={Boolean(activeLimit.download_kbps || activeLimit.upload_kbps)}
            />
          </div>
        </td>

        <td className="py-2.5 px-3">
          <SingleLiveSpeedCell
            appId={exe.id}
            exePathLower={exePathLower}
            fallback={fallback}
          />
        </td>

        <td className="py-2.5 px-4">
          <SingleDataCell
            appId={exe.id}
            exePathLower={exePathLower}
            fallback={fallback}
            periodActive={periodActive}
            periodUsage={periodUsage}
          />
        </td>
      </tr>
    );
  }
);
ExecutableRow.displayName = 'ExecutableRow';

interface ScopedRuntimeRowProps {
  rt: ScopedRuntimeUsage;
  isMatched: boolean;
  fallback: FallbackStatsIndex;
  periodActive: boolean;
  periodUsage?: AppPeriodUsage;
  busy: boolean;
  showJump: boolean;
  onSetExecutableRule: (exeId: string, action: RuleAction) => void;
  onJumpToStandalone: (runtimeName: string) => void;
}

const ScopedRuntimeRow: React.FC<ScopedRuntimeRowProps> = React.memo(
  ({
    rt,
    isMatched,
    fallback,
    periodActive,
    periodUsage,
    busy,
    showJump,
    onSetExecutableRule,
    onJumpToStandalone,
  }) => {
    const { t } = useTranslation();
    const rtPathLower = rt.exe_path.trim().toLowerCase();
    const standaloneAllowed = rt.standalone_action === 'allow';
    const pidText =
      rt.active_pids.length > 0
        ? `${rt.active_pids.slice(0, 3).join(', ')}${
            rt.parent_pids.length > 0 ? ` ← ${rt.parent_pids[0]}` : ''
          }`
        : '';

    return (
      <tr
        className={`transition-colors ${
          isMatched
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
                  <Badge variant={standaloneAllowed ? 'success' : 'danger'} className="text-[10px]">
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
                  <span dir="ltr" className="text-[10px] font-mono text-[var(--muted-text)]">
                    PID {pidText}
                  </span>
                )}
              </div>
              <p
                dir="ltr"
                title={rt.exe_path}
                className="text-[11px] text-[var(--muted-text)] font-mono truncate max-w-[270px] mt-0.5 select-text"
              >
                {rt.exe_path}
              </p>
            </div>
          </div>
        </td>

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
                  aria-pressed={rt.standalone_action === act}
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
            {showJump && (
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
          <SingleLiveSpeedCell
            appId={rt.runtime_exe_id}
            exePathLower={rtPathLower}
            fallback={fallback}
          />
        </td>

        <td className="py-2.5 px-4">
          <SingleDataCell
            appId={rt.runtime_exe_id}
            exePathLower={rtPathLower}
            fallback={fallback}
            periodActive={periodActive}
            periodUsage={periodUsage}
          />
        </td>
      </tr>
    );
  }
);
ScopedRuntimeRow.displayName = 'ScopedRuntimeRow';

interface FamilyGroupRowsProps {
  fam: AppFamily;
  isExpanded: boolean;
  normQuery: string;
  fallback: FallbackStatsIndex;
  periodUsageByApp?: Map<string, AppPeriodUsage>;
  periodActive: boolean;
  busy: boolean;
  showInspect: boolean;
  showJump: boolean;
  onToggleExpand: (familyId: string) => void;
  onSetFamilyRule: (familyId: string, action: RuleAction, skipCritical?: boolean) => void;
  onSetExecutableRule: (exeId: string, action: RuleAction) => void;
  onEditLimit: (target: SpeedLimitTarget, title: string, limit: SpeedLimitRule) => void;
  onInspectFamily: (family: AppFamily) => void;
  onJumpToStandalone: (runtimeName: string) => void;
}

const FamilyGroupRows: React.FC<FamilyGroupRowsProps> = React.memo(
  ({
    fam,
    isExpanded,
    normQuery,
    fallback,
    periodUsageByApp,
    periodActive,
    busy,
    showInspect,
    showJump,
    onToggleExpand,
    onSetFamilyRule,
    onSetExecutableRule,
    onEditLimit,
    onInspectFamily,
    onJumpToStandalone,
  }) => {
    const { t, isRtl } = useTranslation();
    const [showAllInSearch, setShowAllInSearch] = useState(false);

    useEffect(() => {
      setShowAllInSearch(false);
    }, [normQuery]);

    const famRunning = useMemo(() => fam.executables.some((e) => e.is_running), [fam.executables]);

    const { visibleExes, visibleRuntimes, matchedExeCount, matchedRuntimeCount, hiddenSiblingCount } =
      useMemo(() => {
        const rawRuntimes = fam.scoped_runtimes ?? [];
        if (!normQuery) {
          return {
            visibleExes: fam.executables,
            visibleRuntimes: rawRuntimes,
            matchedExeCount: 0,
            matchedRuntimeCount: 0,
            hiddenSiblingCount: 0,
          };
        }

        const scoredExes = fam.executables.map((exe) => ({
          exe,
          score: scoreSearchMatch(normQuery, exe.name, exe.exe_path, exe.publisher),
        }));
        const matchedExes = scoredExes
          .filter((item) => item.score > 0)
          .sort((a, b) => b.score - a.score)
          .map((item) => item.exe);

        const scoredRuntimes = rawRuntimes.map((rt) => ({
          rt,
          score: scoreSearchMatch(normQuery, rt.name, rt.exe_path),
        }));
        const matchedRuntimes = scoredRuntimes
          .filter((item) => item.score > 0)
          .sort((a, b) => b.score - a.score)
          .map((item) => item.rt);

        const hasChildMatch = matchedExes.length > 0 || matchedRuntimes.length > 0;
        if (!hasChildMatch || showAllInSearch) {
          const allExesSorted = [...scoredExes]
            .sort((a, b) => b.score - a.score)
            .map((item) => item.exe);
          const allRuntimesSorted = [...scoredRuntimes]
            .sort((a, b) => b.score - a.score)
            .map((item) => item.rt);
          return {
            visibleExes: allExesSorted,
            visibleRuntimes: allRuntimesSorted,
            matchedExeCount: matchedExes.length,
            matchedRuntimeCount: matchedRuntimes.length,
            hiddenSiblingCount: 0,
          };
        }

        return {
          visibleExes: matchedExes,
          visibleRuntimes: matchedRuntimes,
          matchedExeCount: matchedExes.length,
          matchedRuntimeCount: matchedRuntimes.length,
          hiddenSiblingCount:
            fam.executables.length - matchedExes.length + (rawRuntimes.length - matchedRuntimes.length),
        };
      }, [fam.executables, fam.scoped_runtimes, normQuery, showAllInSearch]);

    const totalSearchMatches = matchedExeCount + matchedRuntimeCount;
    const totalFamilyMembers = fam.executables.length + (fam.scoped_runtimes?.length ?? 0);

    const CollapseChevron = isExpanded ? ChevronDown : isRtl ? ChevronLeft : ChevronRight;
    const toggleAriaLabel = `${isExpanded ? t.collapseRowLabel : t.expandRowLabel}: ${fam.name}`;

    return (
      <>
        <tr className="hover:bg-slate-500/5 transition-colors">
          <td className="py-3 px-4">
            <div className="flex items-center gap-2.5 min-w-0">
              <button
                type="button"
                onClick={() => onToggleExpand(fam.id)}
                className="p-1 rounded-lg text-[var(--muted-text)] hover:text-[var(--foreground)] hover:bg-slate-500/10 shrink-0"
                aria-expanded={isExpanded}
                aria-label={toggleAriaLabel}
              >
                <CollapseChevron className="w-4 h-4" />
              </button>

              <LazyFamilyIcon appId={fam.id} initialIcon={fam.icon_base64} name={fam.name} />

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
                    {normQuery && totalSearchMatches > 0
                      ? isRtl
                        ? `${totalSearchMatches} مطابق من ${totalFamilyMembers}`
                        : `${totalSearchMatches} / ${totalFamilyMembers} matching`
                      : `${fam.executables.length} ${t.membersCount}`}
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
                  className="text-[11px] text-[var(--muted-text)] truncate max-w-[230px] xl:max-w-[300px] font-mono mt-0.5 select-text"
                >
                  {fam.publisher ? `${fam.publisher} • ` : ''}
                  {fam.install_root}
                </p>
              </div>
            </div>
          </td>

          <td className="py-3 px-3">
            <div className="inline-flex items-center gap-2.5">
              {fam.executables.some((e) => e.is_system_critical) ? (
                <>
                  <Switch
                    checked={fam.action === 'allow'}
                    disabled={busy}
                    activeColor="#10B981"
                    ariaLabel={`${fam.name} ${fam.action}`}
                    onChange={(allow) => onSetFamilyRule(fam.id, allow ? 'allow' : 'block', true)}
                  />
                  <Badge variant={fam.action === 'allow' ? 'info' : 'warning'}>
                    <ShieldCheck className="w-3 h-3" />
                    {fam.action === 'allow' ? t.allow : t.block}
                  </Badge>
                </>
              ) : (
                <>
                  <Switch
                    checked={fam.action === 'allow'}
                    disabled={busy}
                    activeColor="#10B981"
                    ariaLabel={`${fam.name} ${fam.action}`}
                    onChange={(allow) => onSetFamilyRule(fam.id, allow ? 'allow' : 'block')}
                  />
                  <Badge variant={fam.action === 'allow' ? 'success' : 'danger'}>
                    {fam.action === 'allow' ? t.allow : t.block}
                  </Badge>
                </>
              )}
            </div>
          </td>

          <td className="py-3 px-3">
            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={() =>
                  onEditLimit({ scope: 'family', id: fam.id }, fam.name, fam.speed_limit)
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
                <span>{formatCapBadge(fam.speed_limit, t.unlimited)}</span>
              </button>
              <PriorityBadge
                priority={fam.speed_limit.priority}
                hasSpeedCap={Boolean(fam.speed_limit.download_kbps || fam.speed_limit.upload_kbps)}
              />
              {showInspect && (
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

          <td className="py-3 px-3">
            <FamilyLiveSpeedCell executables={fam.executables} fallback={fallback} />
          </td>

          <td className="py-3 px-4">
            <FamilyDataCell
              executables={fam.executables}
              fallback={fallback}
              periodActive={periodActive}
              periodUsageByApp={periodUsageByApp}
            />
          </td>
        </tr>

        {isExpanded &&
          visibleExes.map((exe) => {
            const isMatchedExe = matchesSearchText(
              normQuery,
              exe.name,
              exe.exe_path,
              exe.publisher
            );
            const hasParentInFamily = Boolean(
              exe.parent_exe_id && fam.executables.some((item) => item.id === exe.parent_exe_id)
            );
            return (
              <ExecutableRow
                key={exe.id}
                fam={fam}
                exe={exe}
                isMatched={isMatchedExe}
                hasParentInFamily={hasParentInFamily}
                fallback={fallback}
                periodActive={periodActive}
                periodUsage={periodUsageByApp?.get(exe.id)}
                busy={busy}
                onSetExecutableRule={onSetExecutableRule}
                onEditLimit={onEditLimit}
              />
            );
          })}

        {isExpanded &&
          visibleRuntimes.map((rt) => (
            <ScopedRuntimeRow
              key={`rt-${fam.id}-${rt.runtime_exe_id}`}
              rt={rt}
              isMatched={matchesSearchText(normQuery, rt.name, rt.exe_path)}
              fallback={fallback}
              periodActive={periodActive}
              periodUsage={periodUsageByApp?.get(rt.runtime_exe_id)}
              busy={busy}
              showJump={showJump}
              onSetExecutableRule={onSetExecutableRule}
              onJumpToStandalone={onJumpToStandalone}
            />
          ))}

        {isExpanded && normQuery && totalSearchMatches > 0 && (hiddenSiblingCount > 0 || showAllInSearch) && (
          <tr className="bg-slate-500/[0.02]">
            <td colSpan={5} className="py-1.5 px-4">
              <div className="ps-9">
                <button
                  type="button"
                  onClick={() => setShowAllInSearch((prev) => !prev)}
                  className="text-[11px] font-semibold text-[var(--primary-color)] hover:underline"
                >
                  {showAllInSearch
                    ? isRtl
                      ? `إظهار العناصر المطابقة فقط (${totalSearchMatches})`
                      : `Show matching items only (${totalSearchMatches})`
                    : isRtl
                      ? `عرض باقي العناصر غير المطابقة (${hiddenSiblingCount})`
                      : `Show other non-matching items (${hiddenSiblingCount})`}
                </button>
              </div>
            </td>
          </tr>
        )}
      </>
    );
  }
);
FamilyGroupRows.displayName = 'FamilyGroupRows';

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
  const { t } = useTranslation();
  const [limitEdit, setLimitEdit] = useState<LimitEditState | null>(null);
  const [visibleCount, setVisibleCount] = useState(INITIAL_VISIBLE_FAMILIES);
  const sentinelRef = useRef<HTMLTableRowElement | null>(null);
  const normQuery = searchQuery.trim().toLowerCase();

  // Keep latest callbacks in refs so memoized row components never churn on inline parent lambdas.
  const callbacksRef = useRef({
    onToggleExpand,
    onSetFamilyRule,
    onSetExecutableRule,
    onSetSpeedLimit,
    onInspectFamily,
    onJumpToStandalone,
  });
  callbacksRef.current = {
    onToggleExpand,
    onSetFamilyRule,
    onSetExecutableRule,
    onSetSpeedLimit,
    onInspectFamily,
    onJumpToStandalone,
  };

  const handleToggleExpand = useCallback((familyId: string) => {
    callbacksRef.current.onToggleExpand(familyId);
  }, []);
  const handleSetFamilyRule = useCallback(
    (familyId: string, action: RuleAction, skipCritical?: boolean) => {
      callbacksRef.current.onSetFamilyRule(familyId, action, skipCritical);
    },
    []
  );
  const handleSetExecutableRule = useCallback((exeId: string, action: RuleAction) => {
    callbacksRef.current.onSetExecutableRule(exeId, action);
  }, []);
  const handleEditLimit = useCallback(
    (target: SpeedLimitTarget, title: string, limit: SpeedLimitRule) => {
      setLimitEdit({ target, title, limit });
    },
    []
  );
  const handleInspectFamily = useCallback((family: AppFamily) => {
    callbacksRef.current.onInspectFamily?.(family);
  }, []);
  const handleJumpToStandalone = useCallback((runtimeName: string) => {
    callbacksRef.current.onJumpToStandalone?.(runtimeName);
  }, []);

  // Reset visible window when search query changes so new searches render fast from the top.
  useEffect(() => {
    setVisibleCount(INITIAL_VISIBLE_FAMILIES);
  }, [normQuery]);

  const fallback = useMemo<FallbackStatsIndex>(() => {
    const byId = new Map<string, AppTrafficStats>();
    const byPath = new Map<string, AppTrafficStats>();
    for (const s of trafficStats ?? []) {
      mergeIntoFallbackMap(byId, s.app_id, s);
      if (s.exe_path) {
        mergeIntoFallbackMap(byPath, s.exe_path.trim().toLowerCase(), s);
      }
    }
    return { byId, byPath };
  }, [trafficStats]);

  const effectiveVisibleCount = Math.min(visibleCount, families.length);
  const hasMore = effectiveVisibleCount < families.length;
  const visibleFamilies = useMemo(
    () => families.slice(0, effectiveVisibleCount),
    [families, effectiveVisibleCount]
  );

  // Auto-load next batch when sentinel row approaches the scroll viewport.
  useEffect(() => {
    if (!hasMore || typeof IntersectionObserver === 'undefined') return;
    const node = sentinelRef.current;
    if (!node) return;
    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          setVisibleCount((prev) => Math.min(families.length, prev + VISIBLE_BATCH_SIZE));
        }
      },
      { rootMargin: '280px 0px' }
    );
    observer.observe(node);
    return () => observer.disconnect();
  }, [hasMore, families.length, effectiveVisibleCount]);

  if (families.length === 0) {
    return (
      <div className="rounded-2xl border border-dashed border-[var(--surface-border)] bg-[var(--surface-card)] p-8 text-center text-sm text-[var(--muted-text)]">
        {t.noAppsMatch}
      </div>
    );
  }

  const remaining = families.length - effectiveVisibleCount;
  const nextBatch = Math.min(VISIBLE_BATCH_SIZE, remaining);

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
              {visibleFamilies.map((fam) => (
                <FamilyGroupRows
                  key={fam.id}
                  fam={fam}
                  isExpanded={Boolean(expandedFamilies[fam.id])}
                  normQuery={normQuery}
                  fallback={fallback}
                  periodUsageByApp={periodUsageByApp}
                  periodActive={periodActive}
                  busy={busy}
                  showInspect={Boolean(onInspectFamily)}
                  showJump={Boolean(onJumpToStandalone)}
                  onToggleExpand={handleToggleExpand}
                  onSetFamilyRule={handleSetFamilyRule}
                  onSetExecutableRule={handleSetExecutableRule}
                  onEditLimit={handleEditLimit}
                  onInspectFamily={handleInspectFamily}
                  onJumpToStandalone={handleJumpToStandalone}
                />
              ))}
              {hasMore && (
                <tr ref={sentinelRef} aria-hidden="true">
                  <td colSpan={5} className="h-1 p-0 border-0" />
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {(hasMore || families.length > INITIAL_VISIBLE_FAMILIES) && (
          <div className="border-t border-[var(--surface-border)] bg-slate-500/[0.03] px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="text-[var(--muted-text)] font-medium">
              {t.showingCountOfTotal
                .replace('{shown}', String(effectiveVisibleCount))
                .replace('{total}', String(families.length))}
            </span>
            {hasMore && (
              <button
                type="button"
                onClick={() =>
                  setVisibleCount((prev) => Math.min(families.length, prev + VISIBLE_BATCH_SIZE))
                }
                className="px-3 py-1 rounded-xl border border-[var(--surface-border)] bg-[var(--surface-card)] font-bold text-[var(--primary-color)] hover:bg-[var(--primary-soft)] transition-colors"
              >
                {`${t.loadMoreBtn} (+${nextBatch})`}
              </button>
            )}
          </div>
        )}
      </div>

      {limitEdit && (
        <SpeedLimitEditorModal
          open={true}
          title={limitEdit.title}
          initialRule={limitEdit.limit}
          busy={busy}
          onClose={() => setLimitEdit(null)}
          onSave={(rule) => {
            callbacksRef.current.onSetSpeedLimit(limitEdit.target, rule);
            setLimitEdit(null);
          }}
        />
      )}
    </>
  );
};
