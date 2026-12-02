import { useEffect } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  fetchHostStatus,
  invokeIpc,
  listenConnectionState,
  listenIpcEvents,
  listenSnapshotSync,
  listenTrayActions,
  syncTrayPreferences,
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
      const res = await invokeIpc({ method: 'get_snapshot' }, 'snapshot');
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
  const language = useUIStore((s) => s.language);
  const pushTick = useTelemetryStore((s) => s.pushTick);

  useEffect(() => {
    void syncTrayPreferences({ locale: language });
  }, [language]);

  useEffect(() => {
    let active = true;
    const unlisteners: Array<() => void> = [];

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
      unlisteners.push(unlistenConn);

      const unlistenSnap = await listenSnapshotSync((snap) => {
        if (!active) return;
        useTelemetryStore.getState().seedFromSnapshot(snap);
        queryClient.setQueryData(QUERY_KEYS.snapshot, snap);
      });
      unlisteners.push(unlistenSnap);

      const unlistenTray = await listenTrayActions(() => {
        if (!active) return;
        void queryClient.invalidateQueries({ queryKey: QUERY_KEYS.snapshot });
        void queryClient.invalidateQueries({ queryKey: QUERY_KEYS.hostStatus });
      });
      unlisteners.push(unlistenTray);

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
            queryClient.setQueryData<SystemSnapshot | null | undefined>(
              QUERY_KEYS.snapshot,
              (prev) => (prev ? { ...prev, settings: nextSettings } : prev)
            );
            void syncTrayPreferences({
              locale: useUIStore.getState().language,
              firewallMode: nextSettings.firewall_mode,
              windowsUpdateBlockEnabled: nextSettings.windows_update_block_enabled,
            });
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
            void queryClient.invalidateQueries({ queryKey: ['netlock', 'activity-logs'] });
            break;
          }
          case 'quota_auto_cut_applied':
          case 'quota_threshold_reached': {
            void queryClient.invalidateQueries({ queryKey: QUERY_KEYS.snapshot });
            break;
          }
        }
      });
      unlisteners.push(unlistenEvents);
    };

    void setup();

    return () => {
      active = false;
      for (const unlisten of unlisteners) {
        unlisten();
      }
    };
  }, [queryClient, pushTick]);
}

export function useNetLockMutations() {
  const queryClient = useQueryClient();
  const language = useUIStore((s) => s.language);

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
      void syncTrayPreferences({
        locale: language,
        firewallMode: res.data.firewall_mode,
        windowsUpdateBlockEnabled: res.data.windows_update_block_enabled,
      });
      refreshAll();
    },
  });

  const setUpdateBlock = useMutation({
    mutationFn: (enabled: boolean) =>
      invokeIpc({ method: 'set_update_block', params: { enabled } }, 'update_block_result'),
    onSuccess: (res) => {
      queryClient.setQueryData<SystemSnapshot | null | undefined>(
        QUERY_KEYS.snapshot,
        (prev) =>
          prev
            ? {
                ...prev,
                settings: {
                  ...prev.settings,
                  windows_update_block_enabled: res.data.enabled,
                },
                update_block_report: res.data,
              }
            : prev
      );
      void syncTrayPreferences({
        locale: language,
        windowsUpdateBlockEnabled: res.data.enabled,
      });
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
      void syncTrayPreferences({
        locale: language,
        firewallMode: res.data.firewall_mode,
        windowsUpdateBlockEnabled: res.data.windows_update_restored.enabled,
      });
      refreshAll();
    },
  });

  const setFamilyRule = useMutation({
    mutationFn: (params: { family_id: string; action: RuleAction }) =>
      invokeIpc({ method: 'set_family_rule', params }, 'app_family'),
    onSuccess: refreshAll,
  });

  const setExecutableRule = useMutation({
    mutationFn: (params: { exe_id: string; action: RuleAction }) =>
      invokeIpc({ method: 'set_executable_rule', params }, 'app_family'),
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
      void syncTrayPreferences({
        locale: res.data.locale,
        firewallMode: res.data.firewall_mode,
        windowsUpdateBlockEnabled: res.data.windows_update_block_enabled,
      });
      queryClient.setQueryData<SystemSnapshot | null | undefined>(
        QUERY_KEYS.snapshot,
        (prev) => (prev ? { ...prev, settings: res.data } : prev)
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
