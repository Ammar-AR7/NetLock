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
import { useUsageSummaryQuery } from '@/core/query/useNetLockData';
import { useTelemetryStore } from '@/core/store/useTelemetryStore';
import {
  formatBytes,
  formatDateTimeShort,
  formatDurationSpan,
  formatIconSrc,
  formatSpeedBps,
} from '@/core/utils/format';
import type { AppFamily, AppPeriodUsage, AppTrafficStats } from '@/types/ipc';

interface AppUsageInspectorModalProps {
  family: AppFamily | null;
  connected: boolean;
  initialTimeRange?: TimeRangeSelection;
  onClose: () => void;
}

export const AppUsageInspectorModal: React.FC<AppUsageInspectorModalProps> = ({
  family,
  connected,
  initialTimeRange,
  onClose,
}) => {
  const { t, language, isRtl } = useTranslation();
  const telemetryApps = useTelemetryStore((s) => s.apps);
  const [timeRange, setTimeRange] = useState<TimeRangeSelection>(
    () =>
      initialTimeRange && initialTimeRange.preset !== 'live'
        ? initialTimeRange
        : { ...createDefaultTimeRange(), preset: 'today' }
  );
  const [selectedExeId, setSelectedExeId] = useState<string>('all');

  useEffect(() => {
    setSelectedExeId('all');
    if (initialTimeRange) {
      setTimeRange(
        initialTimeRange.preset === 'live'
          ? { ...initialTimeRange, preset: 'today' }
          : initialTimeRange
      );
    }
  }, [family?.id, initialTimeRange]);

  const resolved = useMemo(
    () => resolveTimeRangeWindow(timeRange, language),
    [timeRange, language]
  );

  const singleFamilyExeId =
    family && family.executables.length === 1 ? family.executables[0].id : null;
  const queryAppId =
    selectedExeId !== 'all' ? selectedExeId : singleFamilyExeId;

  const summaryQuery = useUsageSummaryQuery(
    Boolean(family) && connected,
    resolved.startIso,
    resolved.endIso,
    null,
    queryAppId
  );

  const liveByExeId = useMemo(() => {
    const map = new Map<string, AppTrafficStats>();
    for (const st of telemetryApps) {
      const prev = map.get(st.app_id);
      if (!prev) {
        map.set(st.app_id, { ...st });
      } else {
        prev.upload_bps += st.upload_bps;
        prev.download_bps += st.download_bps;
        prev.upload_bytes_total += st.upload_bytes_total;
        prev.download_bytes_total += st.download_bytes_total;
      }
    }
    return map;
  }, [telemetryApps]);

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
        const dlBytes =
          period?.download_bytes ?? (resolved.isLive ? live?.download_bytes_total ?? 0 : 0);
        const ulBytes =
          period?.upload_bytes ?? (resolved.isLive ? live?.upload_bytes_total ?? 0 : 0);
        return {
          exe,
          dlBytes,
          ulBytes,
          dlBps: live?.download_bps ?? 0,
          ulBps: live?.upload_bps ?? 0,
          blockedAttemptBytes: live?.blocked_attempt_bytes ?? 0,
          firstAt: period?.first_bucket_at ?? null,
          lastAt: period?.last_bucket_at ?? null,
        };
      })
      .sort((a, b) => b.dlBytes + b.ulBytes - (a.dlBytes + a.ulBytes));
  }, [family, selectedExeId, periodByExeId, liveByExeId, resolved.isLive]);

  const topChartTargetAppId =
    queryAppId ?? exeRows[0]?.exe.id ?? family?.executables[0]?.id ?? null;

  const dedicatedChartQuery = useUsageSummaryQuery(
    Boolean(family) && connected && Boolean(topChartTargetAppId) && queryAppId === null,
    resolved.startIso,
    resolved.endIso,
    null,
    topChartTargetAppId
  );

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

  const chartBuckets =
    queryAppId !== null
      ? (summaryQuery.data?.buckets ?? [])
      : (dedicatedChartQuery.data?.buckets ?? []);

  const iconSrc = formatIconSrc(family.icon_base64);

  return (
    <div
      dir={isRtl ? 'rtl' : 'ltr'}
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/65 p-3 sm:p-5 overflow-y-auto"
    >
      <div className="w-full max-w-3xl rounded-2xl border border-[var(--surface-border)] bg-[var(--surface-card)] p-4 sm:p-5 shadow-2xl space-y-4 my-auto">
        {/* Header */}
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
                <h3 className="text-base font-black truncate">{family.name}</h3>
                <Badge variant={family.action === 'allow' ? 'success' : 'danger'}>
                  {family.action === 'allow' ? t.allow : t.block}
                </Badge>
              </div>
              <p dir="ltr" className="text-[11px] font-mono text-[var(--muted-text)] truncate mt-0.5">
                {family.publisher ? `${family.publisher} • ` : ''}
                {family.install_root}
              </p>
            </div>
          </div>
          <Button size="xs" variant="ghost" onClick={onClose} aria-label="Close inspector">
            <X className="w-4 h-4" />
          </Button>
        </div>

        {/* Time Range + Individual Executable Selector */}
        <TimeRangeFilterBar value={timeRange} onChange={setTimeRange} showLivePreset={false} />

        {family.executables.length > 1 && (
          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            <button
              type="button"
              onClick={() => setSelectedExeId('all')}
              className={`px-2.5 py-1 rounded-xl font-bold border transition-all ${
                selectedExeId === 'all'
                  ? 'bg-[var(--primary-color)] text-[var(--color-primary-foreground)] border-transparent'
                  : 'border-[var(--surface-border)] text-[var(--muted-text)] hover:text-[var(--foreground)]'
              }`}
            >
              {t.filterAll} ({family.executables.length})
            </button>
            {family.executables.map((exe) => (
              <button
                key={exe.id}
                type="button"
                onClick={() => setSelectedExeId(exe.id)}
                className={`px-2.5 py-1 rounded-xl font-semibold border transition-all truncate max-w-[180px] ${
                  selectedExeId === exe.id
                    ? 'bg-[var(--primary-color)] text-[var(--color-primary-foreground)] border-transparent'
                    : 'border-[var(--surface-border)] text-[var(--muted-text)] hover:text-[var(--foreground)]'
                }`}
              >
                {exe.name}
              </button>
            ))}
          </div>
        )}

        {/* Per-App Consumption & Duration Summary */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 text-xs">
          <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 space-y-1">
            <span className="inline-flex items-center gap-1 text-[11px] font-bold text-emerald-500">
              <ArrowDown className="w-3.5 h-3.5" />
              <span>{t.chartDownloadLabel}</span>
            </span>
            <p dir="ltr" className="text-base font-black font-mono text-emerald-500">
              {formatBytes(totalDl)}
            </p>
            <p dir="ltr" className="text-[10px] font-mono text-[var(--muted-text)]">
              {t.liveDlSpeed}: {formatSpeedBps(liveDl)}
            </p>
          </div>

          <div className="rounded-xl border border-orange-500/30 bg-orange-500/10 p-3 space-y-1">
            <span className="inline-flex items-center gap-1 text-[11px] font-bold text-orange-500">
              <ArrowUp className="w-3.5 h-3.5" />
              <span>{t.chartUploadLabel}</span>
            </span>
            <p dir="ltr" className="text-base font-black font-mono text-orange-500">
              {formatBytes(totalUl)}
            </p>
            <p dir="ltr" className="text-[10px] font-mono text-[var(--muted-text)]">
              {t.liveUlSpeed}: {formatSpeedBps(liveUl)}
            </p>
          </div>

          <div className="rounded-xl border border-[var(--surface-border)] bg-slate-500/5 p-3 space-y-1">
            <span className="inline-flex items-center gap-1 text-[11px] font-bold text-[var(--muted-text)]">
              <HardDrive className="w-3.5 h-3.5" />
              <span>{t.totalConsumed}</span>
            </span>
            <p dir="ltr" className="text-base font-black font-mono text-[var(--foreground)]">
              {formatBytes(totalDl + totalUl)}
            </p>
            <p className="text-[10px] text-[var(--muted-text)] truncate">
              {t.windowDurationLabel}: {resolved.durationLabel}
            </p>
          </div>

          <div className="rounded-xl border border-[var(--surface-border)] bg-slate-500/5 p-3 space-y-1">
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

        {/* Dedicated Per-App Historical Chart */}
        <div className="space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="font-bold">{t.selectedPeriodUsage}</span>
            {summaryQuery.data?.granularity_used && (
              <Badge variant="neutral">{summaryQuery.data.granularity_used}</Badge>
            )}
          </div>
          <HistoricalUsageChart
            buckets={chartBuckets}
            emptyLabel={t.noHistoryBuckets}
            hoverHintLabel={t.hoverBarsHint}
          />
        </div>

        {/* Executable Breakdown */}
        <div className="space-y-2">
          <h4 className="text-xs font-bold text-[var(--muted-text)]">{t.perExeBreakdown}</h4>
          <div className="max-h-48 overflow-y-auto divide-y divide-[var(--surface-border)] rounded-xl border border-[var(--surface-border)]">
            {exeRows.map(({ exe, dlBytes, ulBytes, dlBps, ulBps, blockedAttemptBytes, firstAt, lastAt }) => (
              <div
                key={exe.id}
                className="px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-xs"
              >
                <div className="flex items-center gap-2 min-w-0 flex-1">
                  <Cpu className="w-3.5 h-3.5 text-[var(--muted-text)] shrink-0" />
                  <div className="min-w-0">
                    <p className="font-semibold truncate">{exe.name}</p>
                    <p dir="ltr" className="text-[10px] font-mono text-[var(--muted-text)] truncate">
                      {exe.exe_path}
                    </p>
                  </div>
                </div>
                <div dir="ltr" className="flex flex-wrap items-center gap-3 font-mono text-[11px] shrink-0">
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
                  {firstAt && lastAt && (
                    <span className="text-[10px] text-[var(--muted-text)]">
                      {formatDurationSpan(
                        Math.max(60_000, Date.parse(lastAt) - Date.parse(firstAt)),
                        language
                      )}
                    </span>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
