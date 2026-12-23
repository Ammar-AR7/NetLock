import React, { useEffect, useMemo, useState } from 'react';
import { ArrowDown, ArrowUp, Clock, Cpu, HardDrive, X } from 'lucide-react';
import { HistoricalUsageChart } from '@/components/charts/TrafficCharts';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import {
  TimeRangeFilterBar,
  createDefaultTimeRange,
  resolveTimeRangeWindow,
  type TimeRangeSelection,
} from '@/components/ui/TimeRangeFilterBar';
import { useTranslation } from '@/core/i18n/useTranslation';
import { useLazyAppIcon, useUsageSummaryQuery } from '@/core/query/useNetLockData';
import { selectAppTrafficStats, useTelemetryStore } from '@/core/store/useTelemetryStore';
import {
  formatBytes,
  formatDateTimeShort,
  formatDurationSpan,
  formatIconSrc,
  formatSpeedBps,
} from '@/core/utils/format';
import type { AppExecutable, AppFamily, AppPeriodUsage } from '@/types/ipc';

interface AppUsageInspectorModalProps {
  family: AppFamily | null;
  connected: boolean;
  initialTimeRange?: TimeRangeSelection;
  onClose: () => void;
}

const EMPTY_EXES: AppExecutable[] = [];

export const AppUsageInspectorModal: React.FC<AppUsageInspectorModalProps> = ({
  family,
  connected,
  initialTimeRange,
  onClose,
}) => {
  const { t, language, isRtl } = useTranslation();
  const [timeRange, setTimeRange] = useState<TimeRangeSelection>(
    () =>
      initialTimeRange && initialTimeRange.preset !== 'live'
        ? initialTimeRange
        : { ...createDefaultTimeRange(), preset: 'today' }
  );
  const [selectedExeId, setSelectedExeId] = useState<string>('all');
  const [exeSearch, setExeSearch] = useState<string>('');
  const [nowMs, setNowMs] = useState<number>(() => Date.now());

  const modalIconB64 = useLazyAppIcon(family?.id, family?.icon_base64, Boolean(family));

  useEffect(() => {
    setSelectedExeId('all');
    setExeSearch('');
    setNowMs(Date.now());
    if (initialTimeRange) {
      setTimeRange(
        initialTimeRange.preset === 'live'
          ? { ...initialTimeRange, preset: 'today' }
          : initialTimeRange
      );
    }
  }, [family?.id, initialTimeRange]);

  // Refresh the relative window anchor periodically while the modal stays open.
  useEffect(() => {
    if (!family || timeRange.preset === 'custom') return;
    setNowMs(Date.now());
    const id = window.setInterval(() => setNowMs(Date.now()), 30_000);
    return () => window.clearInterval(id);
  }, [family, timeRange.preset]);

  // Close cleanly on Escape key.
  useEffect(() => {
    if (!family) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [family, onClose]);

  const familyExes = family?.executables ?? EMPTY_EXES;

  // Stable selector keyed on primitives — avoids React error #185 (infinite loop from useShallow over .map() object literals).
  const liveSignature = useTelemetryStore((s) => {
    if (familyExes.length === 0) return '';
    let out = '';
    for (const exe of familyExes) {
      const st = selectAppTrafficStats(s, exe.id, exe.exe_path.trim().toLowerCase());
      if (st) {
        out += `${exe.id}:${st.download_bps},${st.upload_bps},${st.download_bytes_total},${st.upload_bytes_total},${st.blocked_attempt_bytes ?? 0}|`;
      }
    }
    return out;
  });

  const liveByExeId = useMemo(() => {
    const map = new Map<
      string,
      { dlBps: number; ulBps: number; dlTotal: number; ulTotal: number; blockedAttemptBytes: number }
    >();
    if (!liveSignature) return map;
    for (const part of liveSignature.split('|')) {
      if (!part) continue;
      const sep = part.indexOf(':');
      if (sep <= 0) continue;
      const id = part.slice(0, sep);
      const nums = part.slice(sep + 1).split(',');
      map.set(id, {
        dlBps: Number(nums[0]) || 0,
        ulBps: Number(nums[1]) || 0,
        dlTotal: Number(nums[2]) || 0,
        ulTotal: Number(nums[3]) || 0,
        blockedAttemptBytes: Number(nums[4]) || 0,
      });
    }
    return map;
  }, [liveSignature]);

  const resolved = useMemo(
    () => resolveTimeRangeWindow(timeRange, language, nowMs),
    [timeRange, language, nowMs]
  );

  const singleFamilyExeId = familyExes.length === 1 ? familyExes[0].id : null;
  const queryAppId = selectedExeId !== 'all' ? selectedExeId : singleFamilyExeId;

  // Single get_usage_summary query (reuses Dashboard cache when queryAppId === null).
  const summaryQuery = useUsageSummaryQuery(
    Boolean(family) && connected,
    resolved.startIso,
    resolved.endIso,
    null,
    queryAppId
  );

  const periodByExeId = useMemo(() => {
    const map = new Map<string, AppPeriodUsage>();
    for (const row of summaryQuery.data?.per_app ?? []) {
      map.set(row.app_id, row);
    }
    return map;
  }, [summaryQuery.data]);

  const exeRows = useMemo(() => {
    if (!family) return [];
    return family.executables
      .filter((exe) => selectedExeId === 'all' || exe.id === selectedExeId)
      .map((exe) => {
        const period = periodByExeId.get(exe.id);
        const live = liveByExeId.get(exe.id);
        const dlBytes = period?.download_bytes ?? (resolved.isLive ? (live?.dlTotal ?? 0) : 0);
        const ulBytes = period?.upload_bytes ?? (resolved.isLive ? (live?.ulTotal ?? 0) : 0);
        return {
          exe,
          dlBytes,
          ulBytes,
          dlBps: live?.dlBps ?? 0,
          ulBps: live?.ulBps ?? 0,
          blockedAttemptBytes: live?.blockedAttemptBytes ?? 0,
          firstAt: period?.first_bucket_at ?? null,
          lastAt: period?.last_bucket_at ?? null,
        };
      })
      .sort((a, b) => b.dlBytes + b.ulBytes - (a.dlBytes + a.ulBytes));
  }, [family, selectedExeId, periodByExeId, liveByExeId, resolved.isLive]);

  const filteredExeRows = useMemo(() => {
    const q = exeSearch.trim().toLowerCase();
    if (!q) return exeRows;
    return exeRows.filter(
      ({ exe }) =>
        exe.name.toLowerCase().includes(q) || exe.exe_path.toLowerCase().includes(q)
    );
  }, [exeRows, exeSearch]);

  if (!family) return null;

  let totalDl = 0;
  let totalUl = 0;
  let liveDl = 0;
  let liveUl = 0;
  let minStartMs: number | null = null;
  let maxEndMs: number | null = null;

  for (const row of exeRows) {
    totalDl += row.dlBytes;
    totalUl += row.ulBytes;
    liveDl += row.dlBps;
    liveUl += row.ulBps;
    if (row.firstAt) {
      const ms = Date.parse(row.firstAt);
      if (Number.isFinite(ms) && (minStartMs === null || ms < minStartMs)) minStartMs = ms;
    }
    if (row.lastAt) {
      const ms = Date.parse(row.lastAt);
      if (Number.isFinite(ms) && (maxEndMs === null || ms > maxEndMs)) maxEndMs = ms;
    }
  }

  const trackedSpanLabel =
    minStartMs !== null && maxEndMs !== null
      ? formatDurationSpan(Math.max(60_000, maxEndMs - minStartMs), language)
      : '—';

  const chartBuckets = summaryQuery.data?.buckets ?? [];
  const selectedExeName =
    selectedExeId !== 'all'
      ? (family.executables.find((e) => e.id === selectedExeId)?.name ?? null)
      : null;
  const iconSrc = formatIconSrc(modalIconB64);

  return (
    <div
      dir={isRtl ? 'rtl' : 'ltr'}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/65 p-3 sm:p-5 overflow-hidden"
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="inspector-modal-title"
        className="w-full max-w-4xl h-[88vh] max-h-[820px] flex flex-col overflow-hidden rounded-2xl border border-[var(--surface-border)] bg-[var(--surface-card)] p-4 sm:p-5 shadow-2xl gap-3"
      >
        {/* Fixed Header */}
        <div className="shrink-0 space-y-3">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-3 min-w-0">
              {iconSrc ? (
                <img
                  src={iconSrc}
                  alt={family.name}
                  className="w-10 h-10 rounded-xl object-contain bg-slate-500/10 p-1 shrink-0"
                />
              ) : (
                <div className="w-10 h-10 rounded-xl bg-[var(--primary-soft)] text-[var(--primary-color)] flex items-center justify-center font-black shrink-0">
                  {family.name.charAt(0).toUpperCase()}
                </div>
              )}
              <div className="min-w-0">
                <div className="flex items-center gap-2 flex-wrap">
                  <h3 id="inspector-modal-title" className="text-base font-black truncate">
                    {family.name}
                  </h3>
                  <Badge variant={family.action === 'allow' ? 'success' : 'danger'}>
                    {family.action === 'allow' ? t.allow : t.block}
                  </Badge>
                  <Badge variant="neutral">{family.executables.length}</Badge>
                </div>
                <p
                  dir="ltr"
                  className="text-[11px] font-mono text-[var(--muted-text)] truncate mt-0.5 select-text"
                >
                  {family.publisher ? `${family.publisher} • ` : ''}
                  {family.install_root}
                </p>
              </div>
            </div>
            <Button size="xs" variant="ghost" onClick={onClose} aria-label={t.closeLabel}>
              <X className="w-4 h-4" />
            </Button>
          </div>

          <TimeRangeFilterBar
            value={timeRange}
            onChange={(next) => {
              setNowMs(Date.now());
              setTimeRange(next);
            }}
            showLivePreset={false}
          />

          {/* Fixed KPI Summary Cards */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
            <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-2.5 space-y-0.5">
              <span className="inline-flex items-center gap-1 text-[11px] font-bold text-emerald-500">
                <ArrowDown className="w-3.5 h-3.5" />
                <span>{t.chartDownloadLabel}</span>
              </span>
              <p dir="ltr" className="text-sm sm:text-base font-black font-mono text-emerald-500">
                {formatBytes(totalDl)}
              </p>
              <p dir="ltr" className="text-[10px] font-mono text-[var(--muted-text)]">
                {t.liveDlSpeed}: {formatSpeedBps(liveDl)}
              </p>
            </div>

            <div className="rounded-xl border border-orange-500/30 bg-orange-500/10 p-2.5 space-y-0.5">
              <span className="inline-flex items-center gap-1 text-[11px] font-bold text-orange-500">
                <ArrowUp className="w-3.5 h-3.5" />
                <span>{t.chartUploadLabel}</span>
              </span>
              <p dir="ltr" className="text-sm sm:text-base font-black font-mono text-orange-500">
                {formatBytes(totalUl)}
              </p>
              <p dir="ltr" className="text-[10px] font-mono text-[var(--muted-text)]">
                {t.liveUlSpeed}: {formatSpeedBps(liveUl)}
              </p>
            </div>

            <div className="rounded-xl border border-[var(--surface-border)] bg-slate-500/5 p-2.5 space-y-0.5">
              <span className="inline-flex items-center gap-1 text-[11px] font-bold text-[var(--muted-text)]">
                <HardDrive className="w-3.5 h-3.5" />
                <span>{t.totalConsumed}</span>
              </span>
              <p dir="ltr" className="text-sm sm:text-base font-black font-mono text-[var(--foreground)]">
                {formatBytes(totalDl + totalUl)}
              </p>
              <p className="text-[10px] text-[var(--muted-text)] truncate">
                {t.windowDurationLabel}: {resolved.durationLabel}
              </p>
            </div>

            <div className="rounded-xl border border-[var(--surface-border)] bg-slate-500/5 p-2.5 space-y-0.5">
              <span className="inline-flex items-center gap-1 text-[11px] font-bold text-[var(--muted-text)]">
                <Clock className="w-3.5 h-3.5 text-[var(--primary-color)]" />
                <span>{t.trackedDurationLabel}</span>
              </span>
              <p className="text-sm font-black text-[var(--foreground)]">{trackedSpanLabel}</p>
              {minStartMs !== null && maxEndMs !== null && (
                <p dir="ltr" className="text-[10px] font-mono text-[var(--muted-text)] truncate">
                  {formatDateTimeShort(new Date(minStartMs).toISOString(), language)} →{' '}
                  {formatDateTimeShort(new Date(maxEndMs).toISOString(), language)}
                </p>
              )}
            </div>
          </div>

          {/* Fixed Historical Chart */}
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="font-bold">
                {t.selectedPeriodUsage}
                {selectedExeName
                  ? ` — ${selectedExeName}`
                  : queryAppId === null
                    ? ` (${t.topConsumersAllProfiles})`
                    : ''}
              </span>
              {summaryQuery.data?.granularity_used && (
                <Badge variant="neutral">{summaryQuery.data.granularity_used}</Badge>
              )}
            </div>
            <HistoricalUsageChart
              buckets={chartBuckets}
              locale={language}
              emptyLabel={t.noHistoryBuckets}
              hoverHintLabel={t.hoverBarsHint}
            />
          </div>
        </div>

        {/* Scrollable Executable Breakdown (Fixed modal frame; inner list scrolls) */}
        <div className="flex-1 min-h-0 flex flex-col gap-2 overflow-hidden pt-2 border-t border-[var(--surface-border)]">
          <div className="shrink-0 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <h4 className="text-xs font-bold text-[var(--muted-text)]">
                {t.perExeBreakdown} ({filteredExeRows.length})
              </h4>
              {selectedExeId !== 'all' && (
                <button
                  type="button"
                  onClick={() => setSelectedExeId('all')}
                  className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-[var(--primary-color)] text-[var(--color-primary-foreground)]"
                >
                  {t.filterAll} ({family.executables.length})
                </button>
              )}
            </div>
            {family.executables.length > 5 && (
              <input
                type="text"
                value={exeSearch}
                onChange={(e) => setExeSearch(e.target.value)}
                placeholder={language === 'ar' ? 'ابحث في الملفات...' : 'Filter executables...'}
                className="w-48 sm:w-64 rounded-xl border border-[var(--surface-border)] bg-slate-500/5 px-2.5 py-1 text-[11px] focus:outline-none focus:border-[var(--primary-color)]"
              />
            )}
          </div>

          <div className="flex-1 min-h-0 overflow-y-auto divide-y divide-[var(--surface-border)] rounded-xl border border-[var(--surface-border)]">
            {filteredExeRows.map(
              ({ exe, dlBytes, ulBytes, dlBps, ulBps, blockedAttemptBytes, firstAt, lastAt }) => {
                const startMs = firstAt ? Date.parse(firstAt) : Number.NaN;
                const endMs = lastAt ? Date.parse(lastAt) : Number.NaN;
                const hasValidSpan = Number.isFinite(startMs) && Number.isFinite(endMs);
                const isSelected = selectedExeId === exe.id;

                return (
                  <button
                    key={exe.id}
                    type="button"
                    onClick={() => setSelectedExeId(isSelected ? 'all' : exe.id)}
                    className={`w-full text-start px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-xs transition-colors ${
                      isSelected
                        ? 'bg-[var(--primary-soft)]/50'
                        : 'hover:bg-slate-500/5'
                    }`}
                  >
                    <div className="flex items-center gap-2 min-w-0 flex-1">
                      <Cpu className="w-3.5 h-3.5 text-[var(--muted-text)] shrink-0" />
                      <div className="min-w-0">
                        <p className="font-semibold truncate">{exe.name}</p>
                        <p
                          dir="ltr"
                          className="text-[10px] font-mono text-[var(--muted-text)] truncate select-text"
                        >
                          {exe.exe_path}
                        </p>
                      </div>
                    </div>
                    <div
                      dir="ltr"
                      className="flex flex-wrap items-center gap-3 font-mono text-[11px] shrink-0"
                    >
                      <span className="text-emerald-500 font-bold">
                        ↓ {formatBytes(dlBytes)} ({formatSpeedBps(dlBps)})
                      </span>
                      <span className="text-orange-500 font-bold">
                        ↑ {formatBytes(ulBytes)} ({formatSpeedBps(ulBps)})
                      </span>
                      {blockedAttemptBytes > 0 && (
                        <span className="text-[10px] text-rose-500/80">
                          {t.blockedAttemptsLabel}: {formatBytes(blockedAttemptBytes)}
                        </span>
                      )}
                      {hasValidSpan && (
                        <span className="text-[10px] text-[var(--muted-text)]">
                          {formatDurationSpan(Math.max(60_000, endMs - startMs), language)}
                        </span>
                      )}
                    </div>
                  </button>
                );
              }
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
