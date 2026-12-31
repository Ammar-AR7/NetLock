import React, { useEffect, useMemo, useState } from 'react';
import { open as openFileDialog } from '@tauri-apps/plugin-dialog';
import {
  Activity,
  ArrowDownUp,
  ChevronDown,
  ChevronUp,
  FolderPlus,
  Search,
  ShieldCheck,
  ShieldOff,
} from 'lucide-react';
import { AppTreeTable, scoreSearchMatch } from '@/components/dashboard/AppTreeTable';
import { AppUsageInspectorModal } from '@/components/dashboard/AppUsageInspectorModal';
import { Button } from '@/components/ui/Button';
import { Card } from '@/components/ui/Card';
import { Input } from '@/components/ui/Input';
import { PageIntroBanner } from '@/components/ui/PageIntroBanner';
import {
  TimeRangeFilterBar,
  createDefaultTimeRange,
  resolveTimeRangeWindow,
  type TimeRangeSelection,
} from '@/components/ui/TimeRangeFilterBar';
import { useTranslation } from '@/core/i18n/useTranslation';
import { isTauriRuntime } from '@/core/ipc/client';
import {
  useHostStatusQuery,
  useNetLockMutations,
  useSnapshotQuery,
  useUsageSummaryQuery,
} from '@/core/query/useNetLockData';
import { useTelemetryStore } from '@/core/store/useTelemetryStore';
import { formatBytes, formatSpeedBps } from '@/core/utils/format';
import type { AppFamily, AppPeriodUsage, UsageSummaryPayload } from '@/types/ipc';

type AppFilter = 'all' | 'running' | 'allowed' | 'blocked' | 'limited';

interface DashboardTrafficKpiCardsProps {
  isLive: boolean;
  durationLabel: string;
  usageSummary: UsageSummaryPayload | undefined;
}

/** Isolated subscriber for 1s live speeds & active-network usage so DashboardPage doesn't re-render every second. */
const DashboardTrafficKpiCards: React.FC<DashboardTrafficKpiCardsProps> = ({
  isLive,
  durationLabel,
  usageSummary,
}) => {
  const { t } = useTranslation();
  const apps = useTelemetryStore((s) => s.apps);
  const totalUploadBps = useTelemetryStore((s) => s.totalUploadBps);
  const totalDownloadBps = useTelemetryStore((s) => s.totalDownloadBps);

  const liveTotals = useMemo(() => {
    let dlBytes = 0;
    let ulBytes = 0;
    for (const st of apps) {
      dlBytes += st.download_bytes_active_network;
      ulBytes += st.upload_bytes_active_network;
    }
    return { dlBytes, ulBytes, total: dlBytes + ulBytes };
  }, [apps]);

  const shownDl = isLive ? liveTotals.dlBytes : (usageSummary?.total_download_bytes ?? 0);
  const shownUl = isLive ? liveTotals.ulBytes : (usageSummary?.total_upload_bytes ?? 0);
  const shownTotal = shownDl + shownUl;

  return (
    <>
      <Card className="p-4 flex items-center justify-between gap-3">
        <div className="min-w-0">
          <p className="text-xs font-semibold text-[var(--muted-text)] truncate">{t.kpiLiveRate}</p>
          <div dir="ltr" className="text-sm font-black mt-1 font-mono flex flex-wrap gap-x-2">
            <span className="text-emerald-500">↓ {formatSpeedBps(totalDownloadBps)}</span>
            <span className="text-orange-500">↑ {formatSpeedBps(totalUploadBps)}</span>
          </div>
        </div>
        <div className="w-10 h-10 rounded-xl bg-[var(--primary-soft)] text-[var(--primary-color)] flex items-center justify-center shrink-0">
          <Activity className="w-5 h-5" />
        </div>
      </Card>

      <Card className="p-4 flex items-center justify-between gap-3">
        <div className="min-w-0">
          <p className="text-xs font-semibold text-[var(--muted-text)] truncate">
            {isLive ? t.kpiActiveNetData : `${t.selectedPeriodUsage} (${durationLabel})`}
          </p>
          <p dir="ltr" className="text-xl font-black mt-0.5 font-mono text-[var(--foreground)]">
            {formatBytes(shownTotal)}
          </p>
          <div dir="ltr" className="text-[11px] font-mono flex flex-wrap gap-x-2.5 mt-0.5">
            <span className="text-emerald-500 font-bold">↓ {formatBytes(shownDl)}</span>
            <span className="text-orange-500 font-bold">↑ {formatBytes(shownUl)}</span>
          </div>
        </div>
        <div className="w-10 h-10 rounded-xl bg-orange-500/15 text-orange-500 flex items-center justify-center shrink-0">
          <ArrowDownUp className="w-5 h-5" />
        </div>
      </Card>
    </>
  );
};

export const DashboardPage: React.FC = () => {
  const { t, language } = useTranslation();
  const hostStatus = useHostStatusQuery();
  const connected = hostStatus.data?.connection.connected ?? false;
  const snapshotQuery = useSnapshotQuery(connected);
  const { setFamilyRule, setExecutableRule, setAppSpeedLimit, addManualApp } =
    useNetLockMutations();

  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState<AppFilter>('all');
  const [showAllTools, setShowAllTools] = useState(false);
  const [expandedFamilies, setExpandedFamilies] = useState<Record<string, boolean>>({});
  const [searchExpandOverrides, setSearchExpandOverrides] = useState<Record<string, boolean>>({});
  const [manualInputOpen, setManualInputOpen] = useState(false);
  const [manualPath, setManualPath] = useState('');
  const [timeRange, setTimeRange] = useState<TimeRangeSelection>(createDefaultTimeRange);
  const [nowTick, setNowTick] = useState(() => Date.now());
  const [inspectingFamily, setInspectingFamily] = useState<AppFamily | null>(null);

  useEffect(() => {
    setSearchExpandOverrides({});
  }, [search]);

  useEffect(() => {
    if (timeRange.preset === 'custom') return;
    const interval = window.setInterval(() => {
      setNowTick(Date.now());
    }, 30_000);
    return () => window.clearInterval(interval);
  }, [timeRange.preset]);

  // Primitive key avoids re-rendering DashboardPage every 1s unless active app set changes.
  const activeLiveIdsKey = useTelemetryStore((s) => {
    if (filter !== 'running') return '';
    const ids: string[] = [];
    for (const st of s.apps) {
      if (st.active_connections > 0 || st.upload_bps > 0 || st.download_bps > 0) {
        ids.push(st.app_id);
      }
    }
    ids.sort();
    return ids.join('\0');
  });

  const resolvedWindow = useMemo(
    () => resolveTimeRangeWindow(timeRange, language, nowTick),
    [timeRange, language, nowTick]
  );

  const usageSummaryQuery = useUsageSummaryQuery(
    connected && !resolvedWindow.isLive,
    resolvedWindow.startIso,
    resolvedWindow.endIso,
    null,
    null
  );

  const periodUsageByApp = useMemo(() => {
    const map = new Map<string, AppPeriodUsage>();
    for (const row of usageSummaryQuery.data?.per_app ?? []) {
      map.set(row.app_id, row);
    }
    return map;
  }, [usageSummaryQuery.data]);

  const families = snapshotQuery.data?.families ?? [];
  const snapshotTrafficStats = snapshotQuery.data?.traffic_stats;

  // Build active app IDs from live telemetry (when Running filter is active) and snapshot traffic stats.
  const activeLiveAppIds = useMemo(() => {
    const ids = new Set<string>();
    if (filter === 'running' && activeLiveIdsKey) {
      for (const id of activeLiveIdsKey.split('\0')) {
        if (id) ids.add(id);
      }
    }
    for (const st of snapshotTrafficStats ?? []) {
      if (
        st.active_connections > 0 ||
        st.upload_bps > 0 ||
        st.download_bps > 0 ||
        st.upload_bytes_total > 0 ||
        st.download_bytes_total > 0
      ) {
        ids.add(st.app_id);
      }
    }
    return ids;
  }, [filter, activeLiveIdsKey, snapshotTrafficStats]);

  const ruleCounts = useMemo(() => {
    let allowed = 0;
    let blocked = 0;
    for (const fam of families) {
      if (fam.action === 'allow') allowed += 1;
      else blocked += 1;
    }
    return { allowed, blocked };
  }, [families]);

  const { filteredFamilies, hiddenNonNetworkCount, childMatchedFamilyIds } = useMemo(() => {
    const q = search.trim().toLowerCase();
    let hiddenCount = 0;
    const childMatches = new Set<string>();
    const scoredList: Array<{ fam: AppFamily; score: number }> = [];

    for (const fam of families) {
      if (filter === 'running') {
        const isRunningFamily =
          fam.executables.some((e) => e.is_running || activeLiveAppIds.has(e.id)) ||
          (fam.scoped_runtimes?.some((rt) => rt.active_pids.length > 0) ?? false);
        if (!isRunningFamily) continue;
      }
      if (filter === 'allowed' && fam.action !== 'allow') continue;
      if (filter === 'blocked' && fam.action !== 'block') continue;
      if (filter === 'limited') {
        const famHasLimit =
          Boolean(fam.speed_limit.download_kbps || fam.speed_limit.upload_kbps) ||
          fam.speed_limit.priority !== 'normal' ||
          fam.executables.some(
            (e) =>
              Boolean(e.speed_limit.download_kbps || e.speed_limit.upload_kbps) ||
              e.speed_limit.priority !== 'normal'
          );
        if (!famHasLimit) continue;
      }

      if (!q && filter === 'all') {
        const isEssentialOrNetwork =
          Boolean(fam.is_system_group) ||
          fam.action === 'allow' ||
          fam.speed_limit.priority !== 'normal' ||
          Boolean(fam.speed_limit.download_kbps || fam.speed_limit.upload_kbps) ||
          fam.executables.some(
            (e) =>
              (e.network_capable ?? true) ||
              e.is_running ||
              e.action === 'allow' ||
              e.speed_limit.priority !== 'normal' ||
              Boolean(e.speed_limit.download_kbps || e.speed_limit.upload_kbps) ||
              activeLiveAppIds.has(e.id)
          );
        if (!isEssentialOrNetwork) {
          hiddenCount += 1;
          if (!showAllTools) continue;
        }
      }

      if (!q) {
        scoredList.push({ fam, score: 0 });
        continue;
      }

      const famScore = scoreSearchMatch(q, fam.name, fam.install_root, fam.publisher);
      let bestChildScore = 0;
      for (const e of fam.executables) {
        const s = scoreSearchMatch(q, e.name, e.exe_path, e.publisher);
        if (s > bestChildScore) bestChildScore = s;
      }
      for (const rt of fam.scoped_runtimes ?? []) {
        const s = scoreSearchMatch(q, rt.name, rt.exe_path);
        if (s > bestChildScore) bestChildScore = s;
      }

      const bestScore = Math.max(famScore, bestChildScore);
      if (bestScore > 0) {
        if (bestChildScore > 0) {
          childMatches.add(fam.id);
        }
        scoredList.push({ fam, score: bestScore });
      }
    }

    if (q) {
      scoredList.sort((a, b) => b.score - a.score);
    }

    return {
      filteredFamilies: scoredList.map((item) => item.fam),
      hiddenNonNetworkCount: hiddenCount,
      childMatchedFamilyIds: childMatches,
    };
  }, [families, filter, search, showAllTools, activeLiveAppIds]);

  const effectiveExpandedFamilies = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return expandedFamilies;
    const next: Record<string, boolean> = {};
    for (const fam of filteredFamilies) {
      if (fam.id in searchExpandOverrides) {
        next[fam.id] = searchExpandOverrides[fam.id];
      } else {
        next[fam.id] = childMatchedFamilyIds.has(fam.id);
      }
    }
    return next;
  }, [search, expandedFamilies, filteredFamilies, searchExpandOverrides, childMatchedFamilyIds]);

  const handleToggleExpandAll = (expand: boolean) => {
    const next: Record<string, boolean> = {};
    for (const fam of filteredFamilies) {
      next[fam.id] = expand;
    }
    if (search.trim()) {
      setSearchExpandOverrides(next);
    } else {
      setExpandedFamilies(next);
    }
  };

  const handleBrowseAddApp = async () => {
    if (!isTauriRuntime()) {
      setManualInputOpen((v) => !v);
      return;
    }
    try {
      const selected = await openFileDialog({
        multiple: false,
        filters: [{ name: 'Windows Executable', extensions: ['exe'] }],
      });
      if (typeof selected === 'string' && selected.trim()) {
        addManualApp.mutate({ exe_path: selected, action: 'allow' });
      }
    } catch {
      setManualInputOpen(true);
    }
  };

  const filterChips: Array<{ id: AppFilter; label: string }> = [
    { id: 'all', label: t.filterAll },
    { id: 'running', label: t.filterRunning },
    { id: 'allowed', label: t.filterAllowed },
    { id: 'blocked', label: t.filterBlocked },
    { id: 'limited', label: t.filterLimited },
  ];

  const mutBusy =
    setFamilyRule.isPending ||
    setExecutableRule.isPending ||
    setAppSpeedLimit.isPending ||
    addManualApp.isPending;

  const mutError =
    setFamilyRule.error ||
    setExecutableRule.error ||
    setAppSpeedLimit.error ||
    addManualApp.error;

  return (
    <div className="space-y-4 min-w-0">
      <PageIntroBanner
        title={t.pageIntroDashboardTitle}
        description={t.pageIntroDashboardDesc}
        icon={ShieldCheck}
      />

      {mutError && (
        <div
          dir="ltr"
          className="rounded-xl border border-rose-500/35 bg-rose-500/10 px-3.5 py-2 text-xs font-mono text-rose-500"
        >
          {mutError instanceof Error ? mutError.message : String(mutError)}
        </div>
      )}

      {/* Time Range Filter */}
      <TimeRangeFilterBar value={timeRange} onChange={setTimeRange} />

      {/* KPI Cards */}
      <div data-tour="dashboard-kpis" className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3">
        <Card className="p-4 flex items-center justify-between gap-3">
          <div className="min-w-0">
            <p className="text-xs font-semibold text-[var(--muted-text)] truncate">
              {t.kpiAllowedApps}
            </p>
            <p dir="ltr" className="text-2xl font-black text-emerald-500 mt-1 font-mono">
              {ruleCounts.allowed}
            </p>
          </div>
          <div className="w-10 h-10 rounded-xl bg-emerald-500/15 text-emerald-500 flex items-center justify-center shrink-0">
            <ShieldCheck className="w-5 h-5" />
          </div>
        </Card>

        <Card className="p-4 flex items-center justify-between gap-3">
          <div className="min-w-0">
            <p className="text-xs font-semibold text-[var(--muted-text)] truncate">
              {t.kpiBlockedApps}
            </p>
            <p dir="ltr" className="text-2xl font-black text-rose-500 mt-1 font-mono">
              {ruleCounts.blocked}
            </p>
          </div>
          <div className="w-10 h-10 rounded-xl bg-rose-500/15 text-rose-500 flex items-center justify-center shrink-0">
            <ShieldOff className="w-5 h-5" />
          </div>
        </Card>

        <DashboardTrafficKpiCards
          isLive={resolvedWindow.isLive}
          durationLabel={resolvedWindow.durationLabel}
          usageSummary={usageSummaryQuery.data}
        />
      </div>

      {/* Filter & Actions Toolbar */}
      <Card data-tour="dashboard-filters" className="p-3 sm:p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <div className="relative flex-1 min-w-[220px] max-w-md">
            <Search className="w-4 h-4 text-[var(--muted-text)] absolute top-1/2 -translate-y-1/2 start-3 pointer-events-none" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={t.searchAppsPlaceholder}
              className="ps-9"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              onClick={() => handleToggleExpandAll(true)}
              disabled={filteredFamilies.length === 0}
            >
              <ChevronDown className="w-3.5 h-3.5" />
              <span>{t.expandAll}</span>
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={() => handleToggleExpandAll(false)}
              disabled={filteredFamilies.length === 0}
            >
              <ChevronUp className="w-3.5 h-3.5" />
              <span>{t.collapseAll}</span>
            </Button>
            <Button
              variant="primary"
              size="sm"
              disabled={!connected || mutBusy}
              onClick={() => void handleBrowseAddApp()}
            >
              <FolderPlus className="w-3.5 h-3.5" />
              <span>{t.addManualApp}</span>
            </Button>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5">
            {filterChips.map((chip) => {
              const active = filter === chip.id;
              return (
                <button
                  key={chip.id}
                  type="button"
                  onClick={() => {
                    setFilter(chip.id);
                    if (chip.id === 'running' && connected) {
                      void snapshotQuery.refetch();
                    }
                  }}
                  className={`px-3 py-1 rounded-full text-xs font-bold border transition-all ${
                    active
                      ? 'bg-[var(--primary-color)] text-[var(--color-primary-foreground)] border-transparent shadow-sm'
                      : 'border-[var(--surface-border)] text-[var(--muted-text)] hover:text-[var(--foreground)] hover:bg-slate-500/10'
                  }`}
                >
                  {chip.label}
                </button>
              );
            })}
          </div>

          {filter === 'all' && !search.trim() && (
            <button
              type="button"
              onClick={() => setShowAllTools((prev) => !prev)}
              className={`px-3 py-1 rounded-full text-xs font-bold border transition-all ${
                !showAllTools
                  ? 'border-[var(--primary-color)]/45 bg-[var(--primary-soft)] text-[var(--primary-color)]'
                  : 'border-[var(--surface-border)] text-[var(--muted-text)] hover:text-[var(--foreground)] hover:bg-slate-500/10'
              }`}
            >
              {showAllTools ? t.filterShowAllTools : t.filterEssential}
              {hiddenNonNetworkCount > 0 ? ` (${hiddenNonNetworkCount})` : ''}
            </button>
          )}
        </div>

        {manualInputOpen && (
          <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-[var(--surface-border)]">
            <div className="flex-1 min-w-[240px]">
              <Input
                dir="ltr"
                value={manualPath}
                onChange={(e) => setManualPath(e.target.value)}
                placeholder="C:\Program Files\MyApp\app.exe"
              />
            </div>
            <Button
              size="sm"
              disabled={!connected || !manualPath.trim()}
              onClick={() => {
                addManualApp.mutate(
                  { exe_path: manualPath.trim(), action: 'allow' },
                  {
                    onSuccess: () => {
                      setManualPath('');
                      setManualInputOpen(false);
                    },
                  }
                );
              }}
            >
              {t.allow}
            </Button>
          </div>
        )}
      </Card>

      {/* Expandable App Family Tree Table */}
      <div data-tour="dashboard-tree" className="min-w-0">
        <AppTreeTable
          families={filteredFamilies}
          periodUsageByApp={periodUsageByApp}
          periodActive={!resolvedWindow.isLive}
          searchQuery={search}
          expandedFamilies={effectiveExpandedFamilies}
          busy={mutBusy || !connected}
          onToggleExpand={(id) => {
            if (search.trim()) {
              setSearchExpandOverrides((prev) => ({
                ...prev,
                [id]: !(effectiveExpandedFamilies[id] ?? false),
              }));
            } else {
              setExpandedFamilies((prev) => ({ ...prev, [id]: !prev[id] }));
            }
          }}
          onSetFamilyRule={(family_id, action, skip_critical) =>
            setFamilyRule.mutate({ family_id, action, skip_critical })
          }
          onSetExecutableRule={(exe_id, action) =>
            setExecutableRule.mutate({ exe_id, action })
          }
          onSetSpeedLimit={(target, limit) => setAppSpeedLimit.mutate({ target, limit })}
          onInspectFamily={setInspectingFamily}
          onJumpToStandalone={(runtimeName) => setSearch(runtimeName)}
        />
      </div>

      <AppUsageInspectorModal
        family={inspectingFamily}
        connected={connected}
        initialTimeRange={timeRange}
        onClose={() => setInspectingFamily(null)}
      />
    </div>
  );
};
