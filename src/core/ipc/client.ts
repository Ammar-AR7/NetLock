import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import type {
  AppIconEntry,
  AskToConnectDecision,
  ConnectionSnapshot,
  FirewallMode,
  GlobalShortcutsConfig,
  GlobalShortcutsStatus,
  HostStatusResponse,
  IpcEvent,
  IpcRequest,
  IpcResponse,
  PendingAlertsSnapshot,
  QuotaDecision,
  ServiceAction,
  ShortcutActionEvent,
  SystemSnapshot,
  TaskbarWidgetConfig,
  UpdateCheckResult,
  UpdateProgressPayload,
} from '@/types/ipc';

export function isTauriRuntime(): boolean {
  if (typeof window === 'undefined') return false;
  const w = window as unknown as {
    __TAURI__?: unknown;
    __TAURI_INTERNALS__?: unknown;
  };
  return Boolean(w.__TAURI_INTERNALS__ || w.__TAURI__);
}

export async function invokeIpc<T extends IpcResponse['type']>(
  request: IpcRequest,
  expectedType?: T
): Promise<Extract<IpcResponse, { type: T }> extends never ? IpcResponse : Extract<IpcResponse, { type: T }>> {
  if (!isTauriRuntime()) {
    throw new Error('Tauri desktop runtime is not active.');
  }
  const resp = await invoke<IpcResponse>('ipc_request', { request });
  if (expectedType && resp.type !== expectedType) {
    throw new Error(`Unexpected IPC response type "${resp.type}" (expected "${expectedType}")`);
  }
  return resp as Extract<IpcResponse, { type: T }> extends never
    ? IpcResponse
    : Extract<IpcResponse, { type: T }>;
}

export async function fetchAppVersion(): Promise<string> {
  if (!isTauriRuntime()) {
    return '2.1.0';
  }
  return invoke<string>('get_app_version');
}

export async function openPathInExplorer(path: string): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke('open_path_in_explorer', { path });
}

export async function syncTaskbarWidgetSettings(config: TaskbarWidgetConfig): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke('sync_taskbar_widget_settings', { config });
}

export async function listenTaskbarWidgetChanged(
  handler: (config: TaskbarWidgetConfig) => void
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return () => {};
  return listen<TaskbarWidgetConfig>('netlock://taskbar-widget-changed', (e) => handler(e.payload));
}

export async function listenOpenAnalytics(handler: () => void): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return () => {};
  return listen('netlock://open-analytics', () => handler());
}

export async function fetchAppIcons(appIds: string[]): Promise<AppIconEntry[]> {
  if (!isTauriRuntime() || appIds.length === 0) return [];
  const res = await invokeIpc(
    { method: 'get_app_icons', params: { app_ids: appIds } },
    'app_icons'
  );
  return res.data;
}

export async function dismissAskToConnect(promptId: string): Promise<void> {
  if (!isTauriRuntime() || !promptId) return;
  await invokeIpc({ method: 'dismiss_ask_to_connect', params: { prompt_id: promptId } });
}

export async function fetchHostStatus(): Promise<HostStatusResponse> {
  if (!isTauriRuntime()) {
    return {
      connection: {
        connected: false,
        pipe_name: '\\\\.\\pipe\\NetLockService',
        status_kind: 'browser_preview',
        last_error: 'Running outside Tauri desktop host.',
      },
      diagnostics: {
        elevated: false,
        service_installed: false,
        service_running: false,
        service_binary_path: null,
        diagnostic_note: 'Launch via Tauri desktop app to connect to NetLockService.',
      },
      autostart_enabled: false,
    };
  }
  return invoke<HostStatusResponse>('get_host_status');
}

export async function runServiceAction(action: ServiceAction): Promise<string> {
  if (!isTauriRuntime()) {
    throw new Error('Service elevation is only available inside the Windows desktop app.');
  }
  return invoke<string>('trigger_service_action', { action });
}

export async function syncTrayPreferences(payload: {
  locale: string;
  firewallMode?: FirewallMode;
  windowsUpdateBlockEnabled?: boolean;
}): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke('sync_ui_tray_preferences', {
    locale: payload.locale,
    firewallMode: payload.firewallMode ?? null,
    windowsUpdateBlockEnabled: payload.windowsUpdateBlockEnabled ?? null,
  });
}

export async function setAutostartEnabled(enabled: boolean, locale: string): Promise<boolean> {
  if (!isTauriRuntime()) return false;
  return invoke<boolean>('set_windows_autostart', { enabled, locale });
}

export async function fetchPendingAlerts(): Promise<PendingAlertsSnapshot> {
  if (!isTauriRuntime()) {
    return { ask_prompts: [], quota_alerts: [] };
  }
  return invoke<PendingAlertsSnapshot>('get_pending_alerts');
}

export async function resolveAskPrompt(
  promptId: string,
  decision: AskToConnectDecision
): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke('resolve_ask_to_connect', { promptId, decision });
}

export async function resolveQuotaAlertPrompt(
  alertId: string,
  profileId: string,
  decision: QuotaDecision
): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke('resolve_quota_alert', { alertId, profileId, decision });
}

export async function dismissAlertPopup(): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke('dismiss_alert_popup');
}

export async function previewAlertPopup(kind: 'ask' | 'quota'): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke('preview_alert_popup', { kind });
}

export async function showMainDashboard(): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke('show_main_dashboard');
}

export async function finishSplash(): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke('finish_splash');
}

export async function listenIpcEvents(
  handler: (event: IpcEvent) => void
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return () => {};
  return listen<IpcEvent>('netlock://ipc-event', (e) => handler(e.payload));
}

export async function listenConnectionState(
  handler: (state: ConnectionSnapshot) => void
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return () => {};
  return listen<ConnectionSnapshot>('netlock://connection-state', (e) => handler(e.payload));
}

export async function listenAlertsUpdated(
  handler: (snap: PendingAlertsSnapshot) => void
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return () => {};
  return listen<PendingAlertsSnapshot>('netlock://alerts-updated', (e) => handler(e.payload));
}

export async function listenTrayActions(handler: (action: string) => void): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return () => {};
  return listen<string>('netlock://tray-action', (e) => handler(e.payload));
}

export async function listenSnapshotSync(
  handler: (snapshot: SystemSnapshot) => void
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return () => {};
  return listen<SystemSnapshot>('netlock://snapshot-synced', (e) => handler(e.payload));
}

export async function checkForAppUpdate(): Promise<UpdateCheckResult> {
  if (!isTauriRuntime()) {
    throw new Error('Auto-updater is only available inside the NetLock desktop app.');
  }
  return invoke<UpdateCheckResult>('check_for_app_update');
}

export async function downloadAndInstallUpdate(payload: {
  downloadUrl: string;
  version: string;
  expectedSha256: string | null;
  assetSizeBytes: number | null;
}): Promise<string> {
  if (!isTauriRuntime()) {
    throw new Error('Auto-updater is only available inside the NetLock desktop app.');
  }
  return invoke<string>('download_and_install_update', {
    downloadUrl: payload.downloadUrl,
    version: payload.version,
    expectedSha256: payload.expectedSha256,
    assetSizeBytes: payload.assetSizeBytes,
  });
}

export async function listenUpdateProgress(
  handler: (progress: UpdateProgressPayload) => void
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return () => {};
  return listen<UpdateProgressPayload>('netlock://update-progress', (e) => handler(e.payload));
}

export async function applyGlobalShortcuts(
  config: GlobalShortcutsConfig
): Promise<GlobalShortcutsStatus> {
  if (!isTauriRuntime()) {
    return {
      enabled: config.enabled,
      toggle_window: { shortcut: config.toggle_window, active: false, error: null },
      toggle_unblock_all: { shortcut: config.toggle_unblock_all, active: false, error: null },
      toggle_update_block: { shortcut: config.toggle_update_block, active: false, error: null },
    };
  }
  return invoke<GlobalShortcutsStatus>('apply_global_shortcuts', { config });
}

export async function getGlobalShortcutsStatus(): Promise<GlobalShortcutsStatus> {
  if (!isTauriRuntime()) {
    return {
      enabled: false,
      toggle_window: { shortcut: '', active: false, error: null },
      toggle_unblock_all: { shortcut: '', active: false, error: null },
      toggle_update_block: { shortcut: '', active: false, error: null },
    };
  }
  return invoke<GlobalShortcutsStatus>('get_global_shortcuts_status');
}

export async function listenShortcutTriggered(
  handler: (event: ShortcutActionEvent) => void
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return () => {};
  return listen<ShortcutActionEvent>('netlock://shortcut-triggered', (e) => handler(e.payload));
}
