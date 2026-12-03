import React, { useMemo, useState } from 'react';
import { Activity, BarChart2, BarChart3, ChevronDown, ChevronUp, Network, Trash2 } from 'lucide-react';
import { HistoricalUsageChart, LiveThroughputChart } from '@/components/charts/TrafficCharts';
import { AppUsageInspectorModal } from '@/components/dashboard/AppUsageInspectorModal';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { Card } from '@/components/ui/Card';
import { PageIntroBanner } from '@/components/ui/PageIntroBanner';
import {
  TimeRangeFilterBar,
  createDefaultTimeRange,
  resolveTimeRangeWindow,
  type TimeRangeSelection,
} from '@/components/ui/TimeRangeFilterBar';
import { useTranslation } from '@/core/i18n/useTranslation';
import {
  useActivityLogsQuery,
  useHostStatusQuery,
  useNetLockMutations,
  useSnapshotQuery,
  useUsageSummaryQuery,
} from '@/core/query/useNetLockData';
import { useTelemetryStore } from '@/core/store/useTelemetryStore';
import {
  formatBytes,
  formatDateTimeShort,
  formatDurationSpan,
  formatIconSrc,
  formatSpeedBps,
} from '@/core/utils/format';
import { formatNetworkDisplayName, partitionNetworks } from '@/core/utils/network';
import type { ActivityEventKind, AppFamily, AppPeriodUsage } from '@/types/ipc';

export const AnalyticsPage: React.FC = () => {
  const { t, language } = useTranslation();
  const throughputHistory = useTelemetryStore((s) => s.throughputHistory);
  const telemetryApps = useTelemetryStore((s) => s.apps);
  const telemetryNetworks = useTelemetryStore((s) => s.activeNetworks);

  const hostStatus = useHostStatusQuery();
  const connected = hostStatus.data?.connection.connected ?? false;
  const snapshotQuery = useSnapshotQuery(connected);
  const { clearActivityLogs } = useNetLockMutations();

  const [timeRange, setTimeRange] = useState<TimeRangeSelection>(createDefaultTimeRange);
  const [selectedAppId, setSelectedAppId] = useState<string>('');
  const [selectedProfileId, setSelectedProfileId] = useState<string>('');
  const [topProfileId, setTopProfileId] = useState<string>('');
  const [eventFilter, setEventFilter] = useState<ActivityEventKind | null>(null);
  const [showSecondaryAdapters, setShowSecondaryAdapters] = useState(false);
  const [inspectingFamily, setInspectingFamily] = useState<AppFamily | null>(null);

  const resolvedWindow = useMemo(
    () => resolveTimeRangeWindow(timeRange, language),
    [timeRange, language]
  );

  const summaryQuery = useUsageSummaryQuery(
    connected,
    resolvedWindow.startIso,
    resolvedWindow.endIso,
    selectedProfileId || null,
    selectedAppId || null
  );
  const topWindowStart = resolvedWindow.isLive ? '2020-01-01T00:00:00.000Z' : resolvedWindow.startIso;
  const topProfileSummaryQuery = useUsageSummaryQuery(
    connected && topProfileId !== '',
    topWindowStart,
    resolvedWindow.endIso,
    topProfileId || null,
    null
  );
  const logsQuery = useActivityLogsQuery(connected, eventFilter);

  const logs = logsQuery.data ?? snapshotQuery.data?.recent_activity ?? [];
  const filteredLogs = useMemo(() => {
    if (!eventFilter) return logs;
    return logs.filter((entry) => entry.event_kind === eventFilter);
  }, [logs, eventFilter]);

  const topConsumers = useMemo(() => {
    const families = snapshotQuery.data?.families ?? [];
    const liveStats =
      telemetryApps.length > 0 ? telemetryApps : (snapshotQuery.data?.traffic_stats ?? []);

    const famById = new Map<string, AppFamily>();
    const famByExeId = new Map<string, AppFamily>();
    const famByPath = new Map<string, AppFamily>();
    for (const fam of families) {
      famById.set(fam.id, fam);
      for (const exe of fam.executables) {
        famByExeId.set(exe.id, fam);
        famByPath.set(exe.exe_path.trim().toLowerCase(), fam);
      }
    }

    const periodMap = new Map<string, AppPeriodUsage>();
    for (const row of summaryQuery.data?.per_app ?? []) {
      periodMap.set(row.app_id, row);
    }

    interface ConsumerAgg {
      key: string;
      name: string;
      family: AppFamily | null;
      downloadBps: number;
      uploadBps: number;
      downloadBytes: number;
      uploadBytes: number;
      totalBytes: number;
      blockedAttemptBytes: number;
      firstMs: number | null;
      lastMs: number | null;
    }

    const byKey = new Map<string, ConsumerAgg>();
    const liveSeenIds = new Set<string>();

    const upsert = (
      key: string,
      name: string,
      family: AppFamily | null,
      dlBps: number,
      ulBps: number,
      dlBytes: number,
      ulBytes: number,
      blockedAttemptBytes: number,
      firstAt: string | null,
      lastAt: string | null
    ) => {
      const existing = byKey.get(key) ?? {
        key,
        name,
        family,
        downloadBps: 0,
        uploadBps: 0,
        downloadBytes: 0,
        uploadBytes: 0,
        totalBytes: 0,
        blockedAttemptBytes: 0,
        firstMs: null,
        lastMs: null,
      };
      if (!existing.family && family) existing.family = family;
      existing.downloadBps += dlBps;
      existing.uploadBps += ulBps;
      existing.downloadBytes += dlBytes;
      existing.uploadBytes += ulBytes;
      existing.totalBytes += dlBytes + ulBytes;
      existing.blockedAttemptBytes += blockedAttemptBytes;
      if (firstAt) {
        const ms = Date.parse(firstAt);
        if (Number.isFinite(ms) && (existing.firstMs === null || ms < existing.firstMs)) {
          existing.firstMs = ms;
        }
      }
      if (lastAt) {
        const ms = Date.parse(lastAt);
        if (Number.isFinite(ms) && (existing.lastMs === null || ms > existing.lastMs)) {
          existing.lastMs = ms;
        }
      }
      byKey.set(key, existing);
    };

    if (topProfileId !== '') {
      for (const p of topProfileSummaryQuery.data?.per_app ?? []) {
        const fam = famByExeId.get(p.app_id) ?? null;
        const exeName = fam?.executables.find((e) => e.id === p.app_id)?.name ?? p.app_id;
        const key = fam?.id ?? p.app_id;
        upsert(
          key,
          fam?.name ?? exeName,
          fam,
          0,
          0,
          p.download_bytes,
          p.upload_bytes,
          0,
          p.first_bucket_at,
          p.last_bucket_at
        );
      }

      return Array.from(byKey.values())
        .filter((item) => item.totalBytes > 0)
        .sort((a, b) => b.totalBytes - a.totalBytes)
        .slice(0, 50);
    }

    for (const st of liveStats) {
      liveSeenIds.add(st.app_id);
      const normPath = st.exe_path.trim().toLowerCase();
      const fam = famById.get(st.family_id) ?? famByExeId.get(st.app_id) ?? famByPath.get(normPath) ?? null;
      const key = (fam?.id || st.family_id)?.trim() || normPath;
      const exeName = st.exe_path.split('\\').pop() || st.app_id;
      const name = fam?.name ?? exeName;
      const period = periodMap.get(st.app_id);

      const dlBytes = resolvedWindow.isLive
        ? st.download_bytes_total
        : (period?.download_bytes ?? 0);
      const ulBytes = resolvedWindow.isLive
        ? st.upload_bytes_total
        : (period?.upload_bytes ?? 0);

      upsert(
        key,
        name,
        fam,
        st.download_bps,
        st.upload_bps,
        dlBytes,
        ulBytes,
        st.blocked_attempt_bytes ?? 0,
        period?.first_bucket_at ?? null,
        period?.last_bucket_at ?? null
      );
    }

    if (!resolvedWindow.isLive && summaryQuery.data) {
      for (const p of summaryQuery.data.per_app) {
        if (liveSeenIds.has(p.app_id)) continue;
        const fam = famByExeId.get(p.app_id) ?? null;
        const exeName =
          fam?.executables.find((e) => e.id === p.app_id)?.name ?? p.app_id;
        const key = fam?.id ?? p.app_id;
        upsert(
          key,
          fam?.name ?? exeName,
          fam,
          0,
          0,
          p.download_bytes,
          p.upload_bytes,
          0,
          p.first_bucket_at,
          p.last_bucket_at
        );
      }
    }

    return Array.from(byKey.values())
      .filter((item) => item.totalBytes > 0 || item.downloadBps + item.uploadBps > 0)
      .sort((a, b) => {
        if (b.totalBytes !== a.totalBytes) return b.totalBytes - a.totalBytes;
        return b.downloadBps + b.uploadBps - (a.downloadBps + a.uploadBps);
      })
      .slice(0, 50);
  }, [
    snapshotQuery.data,
    telemetryApps,
    summaryQuery.data,
    topProfileSummaryQuery.data,
    topProfileId,
    resolvedWindow.isLive,
  ]);

  const maxConsumerBytes = Math.max(1, ...topConsumers.map((c) => c.totalBytes));
  const rawNetworks =
    telemetryNetworks.length > 0 ? telemetryNetworks : (snapshotQuery.data?.active_networks ?? []);
  const { primary: primaryNetworks, secondary: secondaryNetworks } = useMemo(
    () => partitionNetworks(rawNetworks),
    [rawNetworks]
  );

  const kindBadgeVariant = (kind: ActivityEventKind): 'success' | 'danger' | 'warning' | 'info' | 'neutral' => {
    switch (kind) {
      case 'connection_allowed':
      case 'quota_continue':
        return 'success';
      case 'connection_blocked':
      case 'update_blocked':
      case 'quota_cut':
        return 'danger';
      case 'quota_warning':
      case 'panic_reset':
        return 'warning';
      case 'ask_to_connect_prompt':
      case 'ask_to_connect_decision':
        return 'info';
      default:
        return 'neutral';
    }
  };

  return (
    <div className="space-y-4 min-w-0">
      <PageIntroBanner
        title={t.pageIntroAnalyticsTitle}
        description={t.pageIntroAnalyticsDesc}
        icon={Activity}
      />

      <TimeRangeFilterBar value={timeRange} onChange={setTimeRange} showLivePreset={true} />

      {/* Charts Row */}
      <div data-tour="analytics-charts" className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Card className="p-4 sm:p-5 space-y-3 min-w-0">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-bold truncate">{t.liveThroughputChart}</h3>
            <Badge variant="primary">ETW Live</Badge>
          </div>
          <LiveThroughputChart
            points={throughputHistory}
            locale={language}
            downloadLabel={t.chartDownloadLabel}
            uploadLabel={t.chartUploadLabel}
            peakLabel={t.chartPeakLabel}
          />
        </Card>

        <Card className="p-4 sm:p-5 space-y-3 min-w-0">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 min-w-0">
              <h3 className="text-sm font-bold truncate">{t.historicalUsageChart}</h3>
              {summaryQuery.data?.granularity_used && (
                <Badge variant="neutral">{summaryQuery.data.granularity_used}</Badge>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <select
                value={selectedAppId}
                onChange={(e) => setSelectedAppId(e.target.value)}
                className="h-8 max-w-[140px] rounded-xl border border-[var(--surface-border)] bg-[var(--surface-card)] px-2 text-[11px] font-semibold"
              >
                <option value="">{t.filterAll}</option>
                {(snapshotQuery.data?.families ?? []).flatMap((fam) =>
                  fam.executables.map((exe) => (
                    <option key={exe.id} value={exe.id}>
                      {exe.name}
                    </option>
                  ))
                )}
              </select>
              <select
                value={selectedProfileId}
                onChange={(e) => setSelectedProfileId(e.target.value)}
                className="h-8 max-w-[150px] rounded-xl border border-[var(--surface-border)] bg-[var(--surface-card)] px-2 text-[11px] font-semibold"
              >
                <option value="">
                  {t.profileLabel}: {t.filterAll}
                </option>
                {(snapshotQuery.data?.network_profiles ?? []).map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {summaryQuery.data && (
            <div dir="ltr" className="flex flex-wrap items-center gap-3 text-xs font-mono">
              <span className="text-emerald-500 font-bold">
                ↓ {formatBytes(summaryQuery.data.total_download_bytes)}
              </span>
              <span className="text-orange-500 font-bold">
                ↑ {formatBytes(summaryQuery.data.total_upload_bytes)}
              </span>
              <span className="text-[var(--muted-text)]">
                Σ {formatBytes(summaryQuery.data.total_download_bytes + summaryQuery.data.total_upload_bytes)}
              </span>
            </div>
          )}

          <HistoricalUsageChart
            buckets={summaryQuery.data?.buckets ?? []}
            emptyLabel={t.noHistoryBuckets}
            hoverHintLabel={t.hoverBarsHint}
          />
        </Card>
      </div>

      {/* Top Consumers & Network Interfaces */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 items-start">
        <Card data-tour="analytics-top" className="p-4 sm:p-5 space-y-3 min-w-0">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 min-w-0">
              <BarChart3 className="w-4 h-4 text-[var(--primary-color)] shrink-0" />
              <h3 className="text-sm font-bold truncate">{t.topConsumersTitle}</h3>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <select
                aria-label={t.topConsumersProfileLabel}
                value={topProfileId}
                onChange={(e) => setTopProfileId(e.target.value)}
                className="h-8 max-w-[180px] rounded-xl border border-[var(--surface-border)] bg-[var(--surface-card)] px-2.5 text-[11px] font-semibold text-[var(--foreground)]"
              >
                <option value="">{t.topConsumersAllProfiles}</option>
                {(snapshotQuery.data?.network_profiles ?? []).map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
              <Badge variant="neutral">{resolvedWindow.isLive ? t.timeRangeLive : resolvedWindow.durationLabel}</Badge>
            </div>
          </div>
          {topConsumers.length === 0 ? (
            <p className="text-xs text-[var(--muted-text)] py-4">{t.noAppsMatch}</p>
          ) : (
            <div className="max-h-[420px] overflow-y-auto pe-1.5 space-y-2.5">
              {topConsumers.map((item) => {
                const dlPct = Math.round((item.downloadBytes / maxConsumerBytes) * 100);
                const ulPct = Math.round((item.uploadBytes / maxConsumerBytes) * 100);
                const trackedLabel =
                  item.firstMs !== null && item.lastMs !== null
                    ? formatDurationSpan(Math.max(60_000, item.lastMs - item.firstMs), language)
                    : null;
                const iconSrc = formatIconSrc(item.family?.icon_base64 ?? null);

                return (
                  <div key={item.key} className="space-y-1.5 rounded-xl border border-[var(--surface-border)] p-2.5">
                    <div className="flex flex-wrap items-center justify-between text-xs gap-2">
                      <div className="flex items-center gap-2 min-w-0 flex-1">
                        {iconSrc ? (
                          <img
                            src={iconSrc}
                            alt={item.name}
                            className="w-7 h-7 rounded-lg object-contain bg-slate-500/10 p-0.5 shrink-0"
                          />
                        ) : (
                          <div className="w-7 h-7 rounded-lg bg-[var(--primary-soft)] text-[var(--primary-color)] flex items-center justify-center text-[11px] font-black shrink-0">
                            {item.name.trim().charAt(0).toUpperCase() || 'A'}
                          </div>
                        )}
                        <span className="font-bold truncate">{item.name}</span>
                        {trackedLabel && (
                          <span className="text-[10px] text-[var(--muted-text)] shrink-0">
                            ({trackedLabel})
                          </span>
                        )}
                      </div>
                      {item.family && (
                        <button
                          type="button"
                          onClick={() => setInspectingFamily(item.family)}
                          className="inline-flex items-center gap-1 px-2 py-0.5 rounded-lg border border-[var(--surface-border)] text-[11px] font-semibold text-[var(--muted-text)] hover:text-[var(--primary-color)] hover:bg-slate-500/10 transition-colors shrink-0"
                        >
                          <BarChart2 className="w-3 h-3" />
                          <span>{t.inspectAppBtn}</span>
                        </button>
                      )}
                    </div>

                    <div
                      dir="ltr"
                      className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]"
                    >
                      <div className="flex items-center gap-2.5">
                        <span className="text-emerald-500 font-bold">
                          ↓ {formatSpeedBps(item.downloadBps)}
                        </span>
                        <span className="text-orange-500 font-bold">
                          ↑ {formatSpeedBps(item.uploadBps)}
                        </span>
                      </div>
                      <div className="flex items-center gap-2">
                        <span className="text-emerald-500">↓ {formatBytes(item.downloadBytes)}</span>
                        <span className="text-orange-500">↑ {formatBytes(item.uploadBytes)}</span>
                        <span className="font-bold text-[var(--foreground)]">
                          Σ {formatBytes(item.totalBytes)}
                        </span>
                        {item.blockedAttemptBytes > 0 && (
                          <span className="text-[10px] text-rose-500/80">
                            ({t.blockedAttemptsLabel}: {formatBytes(item.blockedAttemptBytes)})
                          </span>
                        )}
                      </div>
                    </div>

                    <div className="h-2 rounded-full bg-slate-500/15 overflow-hidden flex">
                      <div
                        className="h-full bg-emerald-500"
                        style={{ width: `${Math.max(item.downloadBytes > 0 ? 2 : 0, dlPct)}%` }}
                      />
                      <div
                        className="h-full bg-orange-500"
                        style={{ width: `${Math.max(item.uploadBytes > 0 ? 2 : 0, ulPct)}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </Card>

        <Card className="p-4 sm:p-5 space-y-3 min-w-0">
          <div className="flex items-center gap-2">
            <Network className="w-4 h-4 text-[var(--primary-color)]" />
            <h3 className="text-sm font-bold">{t.activeInterfacesTitle}</h3>
          </div>
          {rawNetworks.length === 0 ? (
            <p className="text-xs text-[var(--muted-text)] py-4">{t.noActiveNetwork}</p>
          ) : (
            <div className="max-h-[420px] overflow-y-auto pe-1.5 space-y-2.5">
              {(primaryNetworks.length > 0 ? primaryNetworks : secondaryNetworks).map((net) => (
                <div
                  key={net.adapter_guid}
                  className="rounded-xl border border-[var(--surface-border)] p-3 text-xs space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-bold truncate">{formatNetworkDisplayName(net)}</span>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <Badge variant="neutral">{net.assigned_profile_name}</Badge>
                      <Badge variant={net.is_connected ? 'success' : 'neutral'}>{net.kind}</Badge>
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                    <span dir="ltr" className="font-mono text-[var(--muted-text)]">
                      {net.ipv4_addresses[0] ?? t.noIpv4}
                    </span>
                    <div dir="ltr" className="font-mono flex items-center gap-3">
                      <span className="text-emerald-500 font-bold">
                        ↓ {formatSpeedBps(net.download_bps)} ({formatBytes(net.download_bytes_session)})
                      </span>
                      <span className="text-orange-500 font-bold">
                        ↑ {formatSpeedBps(net.upload_bps)} ({formatBytes(net.upload_bytes_session)})
                      </span>
                    </div>
                  </div>
                </div>
              ))}

              {primaryNetworks.length > 0 && secondaryNetworks.length > 0 && (
                <div className="pt-1">
                  <button
                    type="button"
                    onClick={() => setShowSecondaryAdapters((v) => !v)}
                    className="w-full flex items-center justify-between rounded-xl border border-[var(--surface-border)] px-3 py-2 text-xs font-semibold text-[var(--muted-text)] hover:text-[var(--foreground)] hover:bg-slate-500/5 transition-colors"
                  >
                    <span>
                      {t.virtualInactiveAdapters} ({secondaryNetworks.length})
                    </span>
                    <span className="inline-flex items-center gap-1">
                      <span>{showSecondaryAdapters ? t.hideBtn : t.showBtn}</span>
                      {showSecondaryAdapters ? (
                        <ChevronUp className="w-3.5 h-3.5" />
                      ) : (
                        <ChevronDown className="w-3.5 h-3.5" />
                      )}
                    </span>
                  </button>

                  {showSecondaryAdapters && (
                    <div className="mt-2 space-y-2">
                      {secondaryNetworks.map((net) => (
                        <div
                          key={net.adapter_guid}
                          className="rounded-xl border border-[var(--surface-border)] bg-slate-500/[0.03] p-2.5 text-xs space-y-1 opacity-80"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-semibold truncate">
                              {formatNetworkDisplayName(net)}
                            </span>
                            <Badge variant={net.is_connected ? 'info' : 'neutral'}>{net.kind}</Badge>
                          </div>
                          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[var(--muted-text)]">
                            <span dir="ltr" className="font-mono">
                              {net.ipv4_addresses[0] ?? t.noIpv4}
                            </span>
                            <span dir="ltr" className="font-mono flex items-center gap-2">
                              <span className="text-emerald-500">↓ {formatSpeedBps(net.download_bps)}</span>
                              <span className="text-orange-500">↑ {formatSpeedBps(net.upload_bps)}</span>
                            </span>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </Card>
      </div>

      {/* Live Activity Feed */}
      <Card data-tour="analytics-feed" className="p-4 sm:p-5 space-y-3 min-w-0">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-bold">{t.activityFeedTitle}</h3>
          <Button
            size="xs"
            variant="outline"
            disabled={!connected || clearActivityLogs.isPending || logs.length === 0}
            onClick={() => clearActivityLogs.mutate()}
          >
            <Trash2 className="w-3.5 h-3.5" />
            <span>{t.clearLogs}</span>
          </Button>
        </div>

        <div className="flex flex-wrap gap-1.5">
          {(
            [
              [null, t.eventAll],
              ['connection_allowed', t.eventAllowed],
              ['connection_blocked', t.eventBlocked],
              ['update_blocked', t.eventUpdateBlocked],
              ['ask_to_connect_prompt', t.eventAskPrompt],
              ['quota_warning', t.eventQuota],
              ['panic_reset', t.eventModePanic],
            ] as Array<[ActivityEventKind | null, string]>
          ).map(([kind, label]) => (
            <button
              key={kind ?? 'all'}
              type="button"
              onClick={() => setEventFilter(kind)}
              className={`px-2.5 py-1 rounded-full text-xs font-bold border transition-all ${
                eventFilter === kind
                  ? 'bg-[var(--primary-color)] text-[var(--color-primary-foreground)] border-transparent'
                  : 'border-[var(--surface-border)] text-[var(--muted-text)] hover:text-[var(--foreground)]'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        {clearActivityLogs.error && (
          <div
            dir="ltr"
            className="rounded-xl border border-rose-500/35 bg-rose-500/10 px-3 py-1.5 text-[11px] font-mono text-rose-500 break-all"
          >
            {clearActivityLogs.error instanceof Error
              ? clearActivityLogs.error.message
              : String(clearActivityLogs.error)}
          </div>
        )}

        <div className="divide-y divide-[var(--surface-border)] max-h-96 overflow-y-auto">
          {filteredLogs.length === 0 ? (
            <p className="text-xs text-[var(--muted-text)] py-6 text-center">
              {t.noActivityLogs}
            </p>
          ) : (
            filteredLogs.map((entry) => (
              <div
                key={entry.id}
                className="py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs"
              >
                <div className="flex items-center gap-2.5 min-w-0 flex-1">
                  <Badge variant={kindBadgeVariant(entry.event_kind)}>{entry.event_kind}</Badge>
                  <div className="min-w-0 flex-1">
                    <p className="font-semibold text-[var(--foreground)] truncate">
                      {entry.app_name || entry.details}
                    </p>
                    <p className="text-[11px] text-[var(--muted-text)] truncate">
                      {entry.details}
                      {entry.remote_addr
                        ? ` • ${entry.remote_addr}:${entry.remote_port ?? 0} (${entry.protocol ?? 'TCP'})`
                        : ''}
                    </p>
                  </div>
                </div>
                <span dir="ltr" className="text-[11px] font-mono text-[var(--muted-text)] shrink-0">
                  {formatDateTimeShort(entry.timestamp, language)}
                </span>
              </div>
            ))
          )}
        </div>
      </Card>

      <AppUsageInspectorModal
        family={inspectingFamily}
        connected={connected}
        initialTimeRange={timeRange}
        onClose={() => setInspectingFamily(null)}
      />
    </div>
  );
};
