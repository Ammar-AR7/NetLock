import { useEffect, useSyncExternalStore } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  fetchAppIcons,
  fetchAppVersion,
  fetchHostStatus,
  invokeIpc,
  isTauriRuntime,
  listenConnectionState,
  listenIpcEvents,
  listenSnapshotSync,
  listenTrayActions,
} from '../ipc/client';
import { useTelemetryStore } from '../store/useTelemetryStore';
import { useUIStore } from '../store/useUIStore';
import type {
  ActivityEventKind,
  ActivityLogEntry,
  AppSettings,
  FirewallMode,
  HistoryGranularity,
  HostStatusResponse,
  NetworkProfile,
  RuleAction,
  SpeedLimitRule,
  SpeedLimitTarget,
  SystemSnapshot,
  UsageSummaryPayload,
} from '@/types/ipc';

export const QUERY_KEYS = {
  appVersion: ['netlock', 'app-version'] as const,
  hostStatus: ['netlock', 'host-status'] as const,
  snapshot: ['netlock', 'snapshot'] as const,
  trafficHistory: (
    appId: string | null,
    profileId: string | null,
    granularity: HistoryGranularity
  ) => ['netlock', 'traffic-history', appId, profileId, granularity] as const,
  usageSummary: (
    startTime: string,
    endTime: string,
    profileId: string | null,
    appId: string | null
  ) => ['netlock', 'usage-summary', startTime, endTime, profileId, appId] as const,
  activityLogs: (kind: ActivityEventKind | null) => ['netlock', 'activity-logs', kind] as const,
};

export interface ThroughputPoint {
  timestamp: string;
  uploadBps: number;
  downloadBps: number;
}

// ---------------------------------------------------------------------------
// Module-level lazy icon cache with 50ms micro-batching queue
// ---------------------------------------------------------------------------

const ICON_BATCH_DELAY_MS = 50;
const ICON_BATCH_MAX_SIZE = 64;

const iconCache = new Map<string, string | null>();
const iconInFlight = new Set<string>();
const iconPendingQueue = new Set<string>();
const iconSubscribers = new Map<string, Set<() => void>>();
let iconFlushTimer: number | null = null;

function notifyIconSubscribers(id: string): void {
  const subs = iconSubscribers.get(id);
  if (!subs) return;
  for (const cb of subs) {
    cb();
  }
}

function flushIconQueue(): void {
  iconFlushTimer = null;
  if (iconPendingQueue.size === 0) return;

  const batch: string[] = [];
  for (const id of iconPendingQueue) {
    batch.push(id);
    if (batch.length >= ICON_BATCH_MAX_SIZE) break;
  }
  for (const id of batch) {
    iconPendingQueue.delete(id);
    iconInFlight.add(id);
  }

  if (iconPendingQueue.size > 0 && iconFlushTimer === null && typeof window !== 'undefined') {
    iconFlushTimer = window.setTimeout(flushIconQueue, ICON_BATCH_DELAY_MS);
  }

  if (!isTauriRuntime()) {
    for (const id of batch) {
      iconInFlight.delete(id);
    }
    return;
  }

  void fetchAppIcons(batch)
    .then((entries) => {
      const received = new Set<string>();
      for (const entry of entries) {
        if (!entry.id) continue;
        received.add(entry.id);
        iconInFlight.delete(entry.id);
        if (entry.icon_base64 && entry.icon_base64.trim()) {
          iconCache.set(entry.id, entry.icon_base64);
          notifyIconSubscribers(entry.id);
        } else {
          iconCache.set(entry.id, null);
        }
      }
      for (const id of batch) {
        iconInFlight.delete(id);
        if (!received.has(id) && !iconCache.has(id)) {
          // Cache miss so we never re-query apps without an icon.
          iconCache.set(id, null);
        }
      }
    })
    .catch(() => {
      // Transient IPC failure: drop in-flight flag so future scroll/mount can retry.
      for (const id of batch) {
        iconInFlight.delete(id);
      }
    });
}

export function requestLazyIcons(ids: string[]): void {
  if (typeof window === 'undefined' || !isTauriRuntime() || ids.length === 0) return;
  let queued = false;
  for (const rawId of ids) {
    const id = rawId?.trim();
    if (!id || iconCache.has(id) || iconInFlight.has(id) || iconPendingQueue.has(id)) {
      continue;
    }
    iconPendingQueue.add(id);
    queued = true;
  }
  if (queued && iconFlushTimer === null) {
    iconFlushTimer = window.setTimeout(flushIconQueue, ICON_BATCH_DELAY_MS);
  }
}

export function useLazyIconBatch(ids: string[]): void {
  const key = ids.join('|');
  useEffect(() => {
    if (!key) return;
    requestLazyIcons(ids);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);
}

function subscribeToIcon(id: string | null | undefined, onStoreChange: () => void): () => void {
  if (!id) return () => {};
  let subs = iconSubscribers.get(id);
  if (!subs) {
    subs = new Set();
    iconSubscribers.set(id, subs);
  }
  subs.add(onStoreChange);
  return () => {
    const current = iconSubscribers.get(id);
    if (!current) return;
    current.delete(onStoreChange);
    if (current.size === 0) {
      iconSubscribers.delete(id);
    }
  };
}

export function useLazyAppIcon(
  id: string | null | undefined,
  initialIcon?: string | null,
  enabled = true
): string | null {
  const normalizedInitial = initialIcon && initialIcon.trim() ? initialIcon : null;
  if (id && normalizedInitial && iconCache.get(id) !== normalizedInitial) {
    iconCache.set(id, normalizedInitial);
  }

  const cachedIcon = useSyncExternalStore(
    (onStoreChange) => subscribeToIcon(id, onStoreChange),
    () => (id ? (iconCache.get(id) ?? null) : null),
    () => null
  );

  useEffect(() => {
    if (!enabled || !id || normalizedInitial || iconCache.has(id)) return;
    requestLazyIcons([id]);
  }, [enabled, id, normalizedInitial]);

  return normalizedInitial ?? cachedIcon;
}

// ---------------------------------------------------------------------------
// Queries
// ---------------------------------------------------------------------------

export function useAppVersionQuery() {
  return useQuery<string>({
    queryKey: QUERY_KEYS.appVersion,
    queryFn: fetchAppVersion,
    staleTime: Infinity,
  });
}

export function useHostStatusQuery() {
  return useQuery<HostStatusResponse>({
    queryKey: QUERY_KEYS.hostStatus,
    queryFn: fetchHostStatus,
    refetchInterval: 8000,
  });
}

export function useSnapshotQuery(connected: boolean) {
  return useQuery<SystemSnapshot | null>({
    queryKey: QUERY_KEYS.snapshot,
    enabled: connected,
    queryFn: async () => {
      const res = await invokeIpc({ method: 'get_snapshot_lite' }, 'snapshot');
      if (res.data) {
        useTelemetryStore.getState().seedFromSnapshot(res.data);
      }
      return res.data;
    },
  });
}

export function useTrafficHistoryQuery(
  connected: boolean,
  appId: string | null,
  networkProfileId: string | null,
  granularity: HistoryGranularity,
  limit = 24
) {
  return useQuery({
    queryKey: QUERY_KEYS.trafficHistory(appId, networkProfileId, granularity),
    enabled: connected,
    queryFn: async () => {
      const res = await invokeIpc(
        {
          method: 'get_traffic_history',
          params: {
            app_id: appId,
            network_profile_id: networkProfileId,
            granularity,
            limit,
          },
        },
        'traffic_history'
      );
      return res.data;
    },
  });
}

export function useUsageSummaryQuery(
  enabled: boolean,
  startTime: string,
  endTime: string,
  networkProfileId: string | null = null,
  appId: string | null = null
) {
  return useQuery<UsageSummaryPayload>({
    queryKey: QUERY_KEYS.usageSummary(startTime, endTime, networkProfileId, appId),
    enabled,
    refetchInterval: 10_000,
    placeholderData: (prev) => prev,
    queryFn: async () => {
      const res = await invokeIpc(
        {
          method: 'get_usage_summary',
          params: {
            start_time: startTime,
            end_time: endTime,
            network_profile_id: networkProfileId,
            app_id: appId,
          },
        },
        'usage_summary'
      );
      return res.data;
    },
  });
}

export function useActivityLogsQuery(connected: boolean, eventKind: ActivityEventKind | null) {
  return useQuery<ActivityLogEntry[]>({
    queryKey: QUERY_KEYS.activityLogs(eventKind),
    enabled: connected,
    queryFn: async () => {
      const res = await invokeIpc(
        {
          method: 'list_activity_logs',
          params: { limit: 150, offset: 0, event_kind: eventKind },
        },
        'activity_logs'
      );
      return res.data;
    },
  });
}

export function useLiveTelemetrySync(): void {
  const queryClient = useQueryClient();
  const pushTick = useTelemetryStore((s) => s.pushTick);

  useEffect(() => {
    let active = true;
    const unlisteners: Array<() => void> = [];
    let activityInvalidateTimer: number | null = null;

    const scheduleActivityInvalidation = () => {
      if (activityInvalidateTimer !== null) return;
      activityInvalidateTimer = window.setTimeout(() => {
        activityInvalidateTimer = null;
        if (active) {
          void queryClient.invalidateQueries({ queryKey: ['netlock', 'activity-logs'] });
        }
      }, 500);
    };

    const registerUnlisten = (fn: () => void) => {
      if (!active) {
        fn();
      } else {
        unlisteners.push(fn);
      }
    };

    const setup = async () => {
      const unlistenConn = await listenConnectionState((conn) => {
        if (!active) return;
        queryClient.setQueryData<HostStatusResponse | undefined>(QUERY_KEYS.hostStatus, (prev) =>
          prev ? { ...prev, connection: conn } : prev
        );
        if (conn.connected) {
          void queryClient.invalidateQueries({ queryKey: QUERY_KEYS.snapshot });
        }
      });
      registerUnlisten(unlistenConn);
      if (!active) return;

      const unlistenSnap = await listenSnapshotSync((snap) => {
        if (!active) return;
        useTelemetryStore.getState().seedFromSnapshot(snap);
        queryClient.setQueryData(QUERY_KEYS.snapshot, snap);
      });
      registerUnlisten(unlistenSnap);
      if (!active) return;

      const unlistenTray = await listenTrayActions(() => {
        if (!active) return;
        void queryClient.invalidateQueries({ queryKey: QUERY_KEYS.snapshot });
        void queryClient.invalidateQueries({ queryKey: QUERY_KEYS.hostStatus });
      });
      registerUnlisten(unlistenTray);
      if (!active) return;

      const unlistenEvents = await listenIpcEvents((ev) => {
        if (!active) return;
        switch (ev.type) {
          case 'traffic_tick': {
            // Keep high-frequency 1s telemetry strictly inside Zustand so static views don't re-render.
            pushTick(ev.data);
            break;
          }
          case 'app_tree_updated': {
            queryClient.setQueryData<SystemSnapshot | null | undefined>(
              QUERY_KEYS.snapshot,
              (prev) => (prev ? { ...prev, families: ev.data } : prev)
            );
            break;
          }
          case 'engine_status_changed': {
            queryClient.setQueryData<SystemSnapshot | null | undefined>(
              QUERY_KEYS.snapshot,
              (prev) => (prev ? { ...prev, engine_status: ev.data } : prev)
            );
            break;
          }
          case 'network_changed': {
            useTelemetryStore.getState().setActiveNetworks(ev.data.active_networks);
            queryClient.setQueryData<SystemSnapshot | null | undefined>(
              QUERY_KEYS.snapshot,
              (prev) =>
                prev
                  ? {
                      ...prev,
                      network_profiles: prev.network_profiles.some(
                        (p) => p.id === ev.data.applied_profile.id
                      )
                        ? prev.network_profiles.map((p) =>
                            p.id === ev.data.applied_profile.id ? ev.data.applied_profile : p
                          )
                        : [...prev.network_profiles, ev.data.applied_profile],
                    }
                  : prev
            );
            void queryClient.invalidateQueries({ queryKey: QUERY_KEYS.snapshot });
            break;
          }
          case 'settings_changed': {
            const nextSettings = ev.data;
            const currentLocale = useUIStore.getState().language;
            queryClient.setQueryData<SystemSnapshot | null | undefined>(
              QUERY_KEYS.snapshot,
              (prev) =>
                prev
                  ? {
                      ...prev,
                      settings: {
                        ...nextSettings,
                        locale: currentLocale,
                      },
                    }
                  : prev
            );
            break;
          }
          case 'activity_logged': {
            queryClient.setQueryData<SystemSnapshot | null | undefined>(
              QUERY_KEYS.snapshot,
              (prev) =>
                prev
                  ? {
                      ...prev,
                      recent_activity: [ev.data, ...prev.recent_activity].slice(0, 150),
                    }
                  : prev
            );
            scheduleActivityInvalidation();
            break;
          }
          case 'quota_auto_cut_applied':
          case 'quota_threshold_reached': {
            void queryClient.invalidateQueries({ queryKey: QUERY_KEYS.snapshot });
            break;
          }
        }
      });
      registerUnlisten(unlistenEvents);
    };

    void setup();

    return () => {
      active = false;
      if (activityInvalidateTimer !== null) {
        window.clearTimeout(activityInvalidateTimer);
        activityInvalidateTimer = null;
      }
      for (const unlisten of unlisteners) {
        unlisten();
      }
    };
  }, [queryClient, pushTick]);
}

export function useNetLockMutations() {
  const queryClient = useQueryClient();

  const refreshAll = () => {
    void queryClient.invalidateQueries({ queryKey: QUERY_KEYS.snapshot });
    void queryClient.invalidateQueries({ queryKey: ['netlock', 'activity-logs'] });
  };

  const setFirewallMode = useMutation({
    mutationKey: ['netlock', 'set_firewall_mode'],
    mutationFn: (mode: FirewallMode) =>
      invokeIpc({ method: 'set_firewall_mode', params: { mode } }, 'firewall_state'),
    onSuccess: (res) => {
      queryClient.setQueryData<SystemSnapshot | null | undefined>(
        QUERY_KEYS.snapshot,
        (prev) =>
          prev
            ? {
                ...prev,
                settings: {
                  ...prev.settings,
                  firewall_mode: res.data.firewall_mode,
                  warp_dns_guard_enabled: res.data.warp_dns_guard_enabled,
                  windows_update_block_enabled: res.data.windows_update_block_enabled,
                },
                engine_status: {
                  ...prev.engine_status,
                  wfp_filter_count: res.data.wfp_filter_count,
                  wfp_active: res.data.firewall_mode !== 'paused' && res.data.wfp_filter_count > 0,
                },
              }
            : prev
      );
      refreshAll();
    },
  });

  const setUpdateBlock = useMutation({
    mutationFn: (enabled: boolean) =>
      invokeIpc({ method: 'set_update_block', params: { enabled } }, 'update_block_result'),
    onSuccess: (res) => {
      queryClient.setQueryData<SystemSnapshot | null | undefined>(
        QUERY_KEYS.snapshot,
        (prev) => {
          if (!prev) return prev;
          const nextWfpActive =
            res.data.enabled && res.data.wfp_rules_active
              ? true
              : prev.settings.firewall_mode !== 'paused' && prev.engine_status.wfp_filter_count > 0;
          return {
            ...prev,
            settings: {
              ...prev.settings,
              windows_update_block_enabled: res.data.enabled,
            },
            engine_status: {
              ...prev.engine_status,
              wfp_active: nextWfpActive,
            },
            update_block_report: res.data,
          };
        }
      );
      refreshAll();
    },
  });

  const setWarpDnsGuard = useMutation({
    mutationFn: (enabled: boolean) =>
      invokeIpc({ method: 'set_warp_dns_guard', params: { enabled } }, 'firewall_state'),
    onSuccess: (res) => {
      queryClient.setQueryData<SystemSnapshot | null | undefined>(
        QUERY_KEYS.snapshot,
        (prev) =>
          prev
            ? {
                ...prev,
                settings: {
                  ...prev.settings,
                  firewall_mode: res.data.firewall_mode,
                  warp_dns_guard_enabled: res.data.warp_dns_guard_enabled,
                  windows_update_block_enabled: res.data.windows_update_block_enabled,
                },
                engine_status: {
                  ...prev.engine_status,
                  wfp_filter_count: res.data.wfp_filter_count,
                  wfp_active: res.data.firewall_mode !== 'paused' && res.data.wfp_filter_count > 0,
                },
              }
            : prev
      );
      refreshAll();
    },
  });

  const panicReset = useMutation({
    mutationFn: () => invokeIpc({ method: 'panic_reset' }, 'panic_reset_result'),
    onSuccess: (res) => {
      queryClient.setQueryData<SystemSnapshot | null | undefined>(
        QUERY_KEYS.snapshot,
        (prev) =>
          prev
            ? {
                ...prev,
                settings: {
                  ...prev.settings,
                  firewall_mode: res.data.firewall_mode,
                  windows_update_block_enabled: res.data.windows_update_restored.enabled,
                },
                engine_status: {
                  ...prev.engine_status,
                  wfp_filter_count: res.data.filters_applied,
                  wfp_active: res.data.filters_applied > 0,
                },
                update_block_report: res.data.windows_update_restored,
              }
            : prev
      );
      refreshAll();
    },
  });

  const setFamilyRule = useMutation({
    mutationFn: (params: { family_id: string; action: RuleAction; skip_critical?: boolean }) =>
      invokeIpc({ method: 'set_family_rule', params }, 'app_family'),
    onMutate: async (params) => {
      await queryClient.cancelQueries({ queryKey: QUERY_KEYS.snapshot });
      const prev = queryClient.getQueryData<SystemSnapshot | null>(QUERY_KEYS.snapshot);
      if (prev) {
        queryClient.setQueryData<SystemSnapshot>(QUERY_KEYS.snapshot, {
          ...prev,
          families: prev.families.map((fam) =>
            fam.id === params.family_id
              ? {
                  ...fam,
                  action: params.action,
                  executables: fam.executables.map((e) =>
                    e.grouping_reason.kind === 'root' && !e.parent_exe_id
                      ? { ...e, action: params.action }
                      : e
                  ),
                }
              : fam
          ),
        });
      }
      return { prev };
    },
    onError: (_err, _params, ctx) => {
      if (ctx?.prev) {
        queryClient.setQueryData(QUERY_KEYS.snapshot, ctx.prev);
      }
    },
    onSuccess: refreshAll,
  });

  const setExecutableRule = useMutation({
    mutationFn: (params: { exe_id: string; action: RuleAction }) =>
      invokeIpc({ method: 'set_executable_rule', params }, 'app_family'),
    onMutate: async (params) => {
      await queryClient.cancelQueries({ queryKey: QUERY_KEYS.snapshot });
      const prev = queryClient.getQueryData<SystemSnapshot | null>(QUERY_KEYS.snapshot);
      if (prev) {
        queryClient.setQueryData<SystemSnapshot>(QUERY_KEYS.snapshot, {
          ...prev,
          families: prev.families.map((fam) =>
            fam.executables.some((e) => e.id === params.exe_id)
              ? {
                  ...fam,
                  executables: fam.executables.map((e) =>
                    e.id === params.exe_id ? { ...e, action: params.action } : e
                  ),
                }
              : fam
          ),
        });
      }
      return { prev };
    },
    onError: (_err, _params, ctx) => {
      if (ctx?.prev) {
        queryClient.setQueryData(QUERY_KEYS.snapshot, ctx.prev);
      }
    },
    onSuccess: refreshAll,
  });

  const setAppSpeedLimit = useMutation({
    mutationFn: (params: { target: SpeedLimitTarget; limit: SpeedLimitRule }) =>
      invokeIpc({ method: 'set_app_speed_limit', params }, 'app_family'),
    onSuccess: refreshAll,
  });

  const addManualApp = useMutation({
    mutationFn: (params: { exe_path: string; action: RuleAction }) =>
      invokeIpc({ method: 'add_manual_app', params }, 'app_family'),
    onSuccess: refreshAll,
  });

  const scanApps = useMutation({
    mutationFn: (include_icons: boolean) =>
      invokeIpc({ method: 'scan_apps', params: { include_icons } }, 'app_tree'),
    onSuccess: (res) => {
      queryClient.setQueryData<SystemSnapshot | null | undefined>(
        QUERY_KEYS.snapshot,
        (prev) => (prev ? { ...prev, families: res.data } : prev)
      );
    },
  });

  const upsertNetworkProfile = useMutation({
    mutationFn: (profile: NetworkProfile) =>
      invokeIpc({ method: 'upsert_network_profile', params: { profile } }, 'network_profile'),
    onSuccess: refreshAll,
  });

  const deleteNetworkProfile = useMutation({
    mutationFn: (profile_id: string) =>
      invokeIpc({ method: 'delete_network_profile', params: { profile_id } }, 'ok'),
    onSuccess: refreshAll,
  });

  const clearActivityLogs = useMutation({
    mutationFn: () => invokeIpc({ method: 'clear_activity_logs' }, 'ok'),
    onSuccess: refreshAll,
  });

  const updateSettings = useMutation({
    mutationFn: (settings: AppSettings) =>
      invokeIpc({ method: 'update_settings', params: { settings } }, 'settings'),
    onSuccess: (res) => {
      const currentLocale = useUIStore.getState().language;
      queryClient.setQueryData<SystemSnapshot | null | undefined>(
        QUERY_KEYS.snapshot,
        (prev) =>
          prev
            ? {
                ...prev,
                settings: {
                  ...res.data,
                  locale: currentLocale,
                },
              }
            : prev
      );
    },
  });

  return {
    setFirewallMode,
    setUpdateBlock,
    setWarpDnsGuard,
    panicReset,
    setFamilyRule,
    setExecutableRule,
    setAppSpeedLimit,
    addManualApp,
    scanApps,
    upsertNetworkProfile,
    deleteNetworkProfile,
    clearActivityLogs,
    updateSettings,
  };
}
