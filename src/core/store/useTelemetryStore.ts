import { create } from 'zustand';
import type { ThroughputPoint } from '../query/useNetLockData';
import type { ActiveNetworkInfo, AppTrafficStats, SystemSnapshot, TrafficSnapshot } from '@/types/ipc';

interface TelemetryState {
  throughputHistory: ThroughputPoint[];
  lastTrafficTick: TrafficSnapshot | null;
  activeNetworks: ActiveNetworkInfo[];
  apps: AppTrafficStats[];
  appsById: Record<string, AppTrafficStats>;
  appsByPath: Record<string, AppTrafficStats>;
  totalUploadBps: number;
  totalDownloadBps: number;
  seedFromSnapshot: (snapshot: Pick<SystemSnapshot, 'active_networks' | 'traffic_stats'>) => void;
  setActiveNetworks: (networks: ActiveNetworkInfo[]) => void;
  pushTick: (tick: TrafficSnapshot) => void;
}

function sumAppRates(
  apps: AppTrafficStats[],
  networks: ActiveNetworkInfo[]
): { uploadBps: number; downloadBps: number } {
  const hasConnectedPhysical = networks.some(
    (n) =>
      n.is_connected &&
      !n.is_vpn_or_warp &&
      (n.kind === 'wifi' || n.kind === 'ethernet' || n.kind === 'mobile')
  );
  if (!hasConnectedPhysical) {
    return { uploadBps: 0, downloadBps: 0 };
  }
  let uploadBps = 0;
  let downloadBps = 0;
  for (const a of apps) {
    uploadBps += a.upload_bps;
    downloadBps += a.download_bps;
  }
  return { uploadBps, downloadBps };
}

function mergeStatsEntry(
  record: Record<string, AppTrafficStats>,
  key: string,
  entry: AppTrafficStats
): void {
  const prev = record[key];
  if (!prev) {
    record[key] = { ...entry };
  } else {
    prev.upload_bps += entry.upload_bps;
    prev.download_bps += entry.download_bps;
    prev.upload_bytes_active_network += entry.upload_bytes_active_network;
    prev.download_bytes_active_network += entry.download_bytes_active_network;
    prev.upload_bytes_total += entry.upload_bytes_total;
    prev.download_bytes_total += entry.download_bytes_total;
    prev.active_connections += entry.active_connections;
    const mergedBlocked = (prev.blocked_attempt_bytes ?? 0) + (entry.blocked_attempt_bytes ?? 0);
    if (mergedBlocked > 0 || prev.blocked_attempt_bytes !== undefined || entry.blocked_attempt_bytes !== undefined) {
      prev.blocked_attempt_bytes = mergedBlocked;
    }
  }
}

function indexAppStats(apps: AppTrafficStats[]): {
  appsById: Record<string, AppTrafficStats>;
  appsByPath: Record<string, AppTrafficStats>;
} {
  const appsById: Record<string, AppTrafficStats> = {};
  const appsByPath: Record<string, AppTrafficStats> = {};
  for (const entry of apps) {
    mergeStatsEntry(appsById, entry.app_id, entry);
    if (entry.exe_path) {
      mergeStatsEntry(appsByPath, entry.exe_path.trim().toLowerCase(), entry);
    }
  }
  return { appsById, appsByPath };
}

export function appTrafficStatsEqual(
  a: AppTrafficStats | undefined,
  b: AppTrafficStats | undefined
): boolean {
  if (a === b) return true;
  if (!a || !b) return false;
  return (
    a.upload_bps === b.upload_bps &&
    a.download_bps === b.download_bps &&
    a.upload_bytes_active_network === b.upload_bytes_active_network &&
    a.download_bytes_active_network === b.download_bytes_active_network &&
    a.upload_bytes_total === b.upload_bytes_total &&
    a.download_bytes_total === b.download_bytes_total &&
    a.active_connections === b.active_connections &&
    (a.blocked_attempt_bytes ?? 0) === (b.blocked_attempt_bytes ?? 0)
  );
}

export function selectAppTrafficStats(
  state: TelemetryState,
  appId: string,
  exePathLower?: string
): AppTrafficStats | undefined {
  return state.appsById[appId] ?? (exePathLower ? state.appsByPath[exePathLower] : undefined);
}

export const useTelemetryStore = create<TelemetryState>((set) => ({
  throughputHistory: [],
  lastTrafficTick: null,
  activeNetworks: [],
  apps: [],
  appsById: {},
  appsByPath: {},
  totalUploadBps: 0,
  totalDownloadBps: 0,
  seedFromSnapshot: (snapshot) =>
    set(() => {
      const { uploadBps, downloadBps } = sumAppRates(
        snapshot.traffic_stats,
        snapshot.active_networks
      );
      const { appsById, appsByPath } = indexAppStats(snapshot.traffic_stats);
      return {
        activeNetworks: snapshot.active_networks,
        apps: snapshot.traffic_stats,
        appsById,
        appsByPath,
        totalUploadBps: uploadBps,
        totalDownloadBps: downloadBps,
      };
    }),
  setActiveNetworks: (networks) =>
    set((state) => {
      const { uploadBps, downloadBps } = sumAppRates(state.apps, networks);
      return {
        activeNetworks: networks,
        totalUploadBps: uploadBps,
        totalDownloadBps: downloadBps,
      };
    }),
  pushTick: (tick) =>
    set((state) => {
      const { appsById, appsByPath } = indexAppStats(tick.apps);
      return {
        lastTrafficTick: tick,
        activeNetworks: tick.active_networks,
        apps: tick.apps,
        appsById,
        appsByPath,
        totalUploadBps: tick.total_upload_bps,
        totalDownloadBps: tick.total_download_bps,
        throughputHistory: [
          ...state.throughputHistory.slice(-45),
          {
            timestamp: tick.timestamp,
            uploadBps: tick.total_upload_bps,
            downloadBps: tick.total_download_bps,
          },
        ],
      };
    }),
}));
