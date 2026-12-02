import { create } from 'zustand';
import type { ThroughputPoint } from '../query/useNetLockData';
import type { ActiveNetworkInfo, AppTrafficStats, SystemSnapshot, TrafficSnapshot } from '@/types/ipc';

interface TelemetryState {
  throughputHistory: ThroughputPoint[];
  lastTrafficTick: TrafficSnapshot | null;
  activeNetworks: ActiveNetworkInfo[];
  apps: AppTrafficStats[];
  totalUploadBps: number;
  totalDownloadBps: number;
  seedFromSnapshot: (snapshot: Pick<SystemSnapshot, 'active_networks' | 'traffic_stats'>) => void;
  setActiveNetworks: (networks: ActiveNetworkInfo[]) => void;
  pushTick: (tick: TrafficSnapshot) => void;
}

function sumRates(networks: ActiveNetworkInfo[]): { uploadBps: number; downloadBps: number } {
  let uploadBps = 0;
  let downloadBps = 0;
  for (const n of networks) {
    uploadBps += n.upload_bps;
    downloadBps += n.download_bps;
  }
  return { uploadBps, downloadBps };
}

export const useTelemetryStore = create<TelemetryState>((set) => ({
  throughputHistory: [],
  lastTrafficTick: null,
  activeNetworks: [],
  apps: [],
  totalUploadBps: 0,
  totalDownloadBps: 0,
  seedFromSnapshot: (snapshot) =>
    set(() => {
      const { uploadBps, downloadBps } = sumRates(snapshot.active_networks);
      return {
        activeNetworks: snapshot.active_networks,
        apps: snapshot.traffic_stats,
        totalUploadBps: uploadBps,
        totalDownloadBps: downloadBps,
      };
    }),
  setActiveNetworks: (networks) =>
    set(() => {
      const { uploadBps, downloadBps } = sumRates(networks);
      return {
        activeNetworks: networks,
        totalUploadBps: uploadBps,
        totalDownloadBps: downloadBps,
      };
    }),
  pushTick: (tick) =>
    set((state) => ({
      lastTrafficTick: tick,
      activeNetworks: tick.active_networks,
      apps: tick.apps,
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
    })),
}));
