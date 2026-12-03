import { create } from 'zustand';
import type { UpdateCheckResult, UpdateProgressPayload } from '@/types/ipc';

interface UpdaterUIState {
  checking: boolean;
  installing: boolean;
  latestRelease: UpdateCheckResult | null;
  progress: UpdateProgressPayload | null;
  lastError: string | null;
  dismissedVersion: string | null;

  setChecking: (checking: boolean) => void;
  setInstalling: (installing: boolean) => void;
  setLatestRelease: (release: UpdateCheckResult | null) => void;
  setProgress: (progress: UpdateProgressPayload | null) => void;
  setLastError: (err: string | null) => void;
  dismissVersionBanner: (version: string) => void;
}

export const useUpdaterStore = create<UpdaterUIState>((set) => ({
  checking: false,
  installing: false,
  latestRelease: null,
  progress: null,
  lastError: null,
  dismissedVersion: null,

  setChecking: (checking) => set({ checking }),
  setInstalling: (installing) => set({ installing }),
  setLatestRelease: (latestRelease) => set({ latestRelease }),
  setProgress: (progress) => set({ progress }),
  setLastError: (lastError) => set({ lastError }),
  dismissVersionBanner: (dismissedVersion) => set({ dismissedVersion }),
}));
