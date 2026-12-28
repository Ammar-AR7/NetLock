export const DEFAULT_UNKNOWN_NETWORK_PROFILE_ID = '__default_unknown__';

export type FirewallMode = 'whitelist_guard' | 'monitor_only' | 'paused';
export type RuleAction = 'allow' | 'block' | 'inherit';
export type TrafficPriority = 'high' | 'normal' | 'low';

export interface SpeedLimitRule {
  download_kbps: number | null;
  upload_kbps: number | null;
  priority: TrafficPriority;
}

export type AppGroupingReason =
  | { kind: 'root' }
  | { kind: 'child_process'; parent_pid: number; child_pid: number }
  | { kind: 'same_install_folder' }
  | { kind: 'same_publisher' }
  | { kind: 'same_folder_and_publisher' };

export type DiscoverySource =
  | 'running_process'
  | 'start_menu'
  | 'program_files'
  | 'registry_uninstall'
  | 'windows_service'
  | 'manual';

export type ProcessRole =
  | 'application'
  | 'helper'
  | 'shared_runtime'
  | 'os_infrastructure'
  | 'service';

export interface AppExecutable {
  id: string;
  family_id: string;
  name: string;
  exe_path: string;
  install_dir: string;
  publisher: string | null;
  publisher_verified: boolean;
  product_name: string | null;
  version: string | null;
  icon_base64: string | null;
  action: RuleAction;
  speed_limit: SpeedLimitRule;
  grouping_reason: AppGroupingReason;
  parent_exe_id: string | null;
  active_pids: number[];
  is_running: boolean;
  is_system_critical: boolean;
  is_windows_update_component: boolean;
  network_capable?: boolean;
  discovery_source: DiscoverySource;
  process_role?: ProcessRole;
  partial_guardrail_note?: string | null;
  first_seen_at: string;
  last_seen_at: string;
}

export interface ScopedRuntimeUsage {
  runtime_exe_id: string;
  runtime_family_id: string;
  name: string;
  exe_path: string;
  active_pids: number[];
  parent_pids: number[];
  standalone_action: RuleAction;
  inherited_from_parent: boolean;
  pid_conflict_with_blocked_parent: boolean;
}

export interface AppFamily {
  id: string;
  name: string;
  publisher: string | null;
  publisher_verified: boolean;
  install_root: string;
  icon_base64: string | null;
  action: RuleAction;
  speed_limit: SpeedLimitRule;
  is_system_group?: boolean;
  executables: AppExecutable[];
  scoped_runtimes?: ScopedRuntimeUsage[];
}

export type GuardrailCategory =
  | 'loopback'
  | 'dhcp'
  | 'dns_client'
  | 'rdp'
  | 'cloudflare_warp'
  | 'encrypted_dns'
  | 'net_lock_internal';

export interface CoreGuardrail {
  id: string;
  name: string;
  name_ar: string;
  category: GuardrailCategory;
  description: string;
  description_ar: string;
  immutable: boolean;
  executables: string[];
  ports: number[];
  active: boolean;
}

export type NetworkAdapterKind =
  | 'wifi'
  | 'ethernet'
  | 'vpn'
  | 'mobile'
  | 'loopback'
  | 'other';

export type QuotaPeriod = 'daily' | 'monthly';
export type QuotaAction = 'ask_cut_continue' | 'auto_cut';

export interface NetworkProfile {
  id: string;
  name: string;
  is_default_unknown_policy: boolean;
  adapter_guid: string | null;
  ssid: string | null;
  adapter_kind: NetworkAdapterKind;
  auto_switch_mode: FirewallMode | null;
  ask_to_connect_enabled: boolean;
  update_block_enabled: boolean;
  quota_enabled: boolean;
  quota_period: QuotaPeriod;
  quota_limit_bytes: number;
  quota_action: QuotaAction;
  quota_cut_active: boolean;
  quota_continued_until: string | null;
  bytes_used_today: number;
  bytes_used_month: number;
  last_connected_at: string | null;
}

export interface ActiveNetworkInfo {
  adapter_guid: string;
  interface_name: string;
  friendly_name: string;
  ssid: string | null;
  kind: NetworkAdapterKind;
  is_connected: boolean;
  is_vpn_or_warp: boolean;
  ipv4_addresses: string[];
  ipv6_addresses: string[];
  assigned_profile_id: string;
  assigned_profile_name: string;
  upload_bps: number;
  download_bps: number;
  upload_bytes_session: number;
  download_bytes_session: number;
}

export interface AppTrafficStats {
  app_id: string;
  exe_path: string;
  family_id: string;
  upload_bps: number;
  download_bps: number;
  upload_bytes_active_network: number;
  download_bytes_active_network: number;
  upload_bytes_total: number;
  download_bytes_total: number;
  active_connections: number;
  blocked_attempt_bytes?: number;
}

export type HistoryGranularity = 'minute' | 'hourly' | 'daily';

export interface TrafficHistoryBucket {
  bucket_start: string;
  granularity: HistoryGranularity;
  app_id: string | null;
  network_profile_id: string | null;
  upload_bytes: number;
  download_bytes: number;
}

export interface AppPeriodUsage {
  app_id: string;
  upload_bytes: number;
  download_bytes: number;
  first_bucket_at: string | null;
  last_bucket_at: string | null;
}

export interface UsageSummaryPayload {
  start_time: string;
  end_time: string;
  granularity_used: HistoryGranularity;
  total_upload_bytes: number;
  total_download_bytes: number;
  per_app: AppPeriodUsage[];
  buckets: TrafficHistoryBucket[];
}

export type ActivityEventKind =
  | 'connection_allowed'
  | 'connection_blocked'
  | 'update_blocked'
  | 'ask_to_connect_prompt'
  | 'ask_to_connect_decision'
  | 'quota_warning'
  | 'quota_cut'
  | 'quota_continue'
  | 'mode_changed'
  | 'panic_reset'
  | 'service_state_changed'
  | 'new_app_installed';

export interface ActivityLogEntry {
  id: number;
  timestamp: string;
  event_kind: ActivityEventKind;
  app_id: string | null;
  app_name: string | null;
  exe_path: string | null;
  network_profile_id: string | null;
  remote_addr: string | null;
  remote_port: number | null;
  protocol: string | null;
  details: string;
}

export type WinDivertStatus =
  | { state: 'active'; shaped_apps: number }
  | { state: 'standby_no_rules' }
  | { state: 'unavailable'; reason: string };

export interface EngineStatus {
  wfp_active: boolean;
  wfp_filter_count: number;
  etw_active: boolean;
  windivert_status: WinDivertStatus;
  elevated: boolean;
  service_running: boolean;
  service_installed: boolean;
  last_error: string | null;
}

export interface WuServiceOutcome {
  service_name: string;
  succeeded: boolean;
  details: string;
}

export interface WindowsUpdateBlockReport {
  enabled: boolean;
  wfp_rules_active: boolean;
  service_outcomes: WuServiceOutcome[];
  restored_from_snapshot: boolean;
}

export interface AppSettings {
  locale: string;
  theme_mode: string;
  primary_color: string;
  autostart_enabled: boolean;
  warp_dns_guard_enabled: boolean;
  windows_update_block_enabled: boolean;
  firewall_mode: FirewallMode;
  taskbar_widget_enabled: boolean;
  taskbar_widget_metric: 'today' | 'session' | 'month';
  taskbar_widget_show_total: boolean;
  taskbar_widget_offset_x: number;
  taskbar_widget_offset_y: number;
  notify_on_new_app_install: boolean;
  taskbar_widget_speed_unit?: 'bytes' | 'bits';
  taskbar_widget_unit_mode?: 'auto' | 'kb' | 'mb';
  taskbar_widget_fixed_width?: boolean;
  taskbar_widget_layout?: 'horizontal' | 'vertical';
  taskbar_widget_show_cpu?: boolean;
  taskbar_widget_show_ram?: boolean;
  taskbar_widget_show_sparkline?: boolean;
  taskbar_widget_multi_monitor?: boolean;
  taskbar_widget_floating_mode?: boolean;
  taskbar_widget_click_through?: boolean;
  taskbar_widget_network_profile_id?: string;
  taskbar_widget_auto_hide_offline?: boolean;
  telemetry_blocklist_enabled?: boolean;
  telemetry_categories?: Record<string, TelemetryCategoryState>;
  excluded_adapter_guids?: string[];
}

export interface TaskbarWidgetConfig {
  enabled: boolean;
  metric: 'today' | 'session' | 'month';
  show_total: boolean;
  offset_x: number;
  offset_y: number;
  locale: string;
  theme: string;
  speed_unit?: 'bytes' | 'bits';
  unit_mode?: 'auto' | 'kb' | 'mb';
  fixed_width?: boolean;
  layout?: 'horizontal' | 'vertical';
  show_cpu?: boolean;
  show_ram?: boolean;
  show_sparkline?: boolean;
  multi_monitor?: boolean;
  floating_mode?: boolean;
  click_through?: boolean;
  auto_hide_offline?: boolean;
}

export type CustomRuleProtocol = 'any' | 'tcp' | 'udp';
export type CustomRuleDirection = 'both' | 'outbound' | 'inbound';
export type AutoRuleMatchKind = 'publisher' | 'folder';
export type TelemetryCategoryState = 'ignore' | 'block' | 'allow';

export interface CustomRule {
  id: string;
  name: string;
  enabled: boolean;
  action: RuleAction;
  app_exe_path?: string | null;
  remote_cidr?: string | null;
  remote_port_range?: string | null;
  protocol: CustomRuleProtocol;
  direction: CustomRuleDirection;
  note?: string | null;
}

export interface PublisherAutoRule {
  id: string;
  pattern: string;
  match_kind: AutoRuleMatchKind;
  action: RuleAction;
  enabled: boolean;
  note?: string | null;
}

export interface DroppedPacketEvent {
  key: string;
  first_seen_at: string;
  last_seen_at: string;
  count: number;
  exe_path: string;
  app_name: string;
  remote_addr: string;
  remote_port: number;
  protocol: string;
  direction: string;
  filter_id: number;
  filter_name?: string | null;
}

export interface TimedAllowEntry {
  scope: string;
  target_id: string;
  label: string;
  expires_at: string;
}

export interface ConfigImportReport {
  dry_run: boolean;
  rules_added_or_updated: number;
  profiles_added_or_updated: number;
  custom_rules_count: number;
  auto_rules_count: number;
  settings_updated: boolean;
  summary: string;
}

export interface AppIconEntry {
  id: string;
  icon_base64: string;
}

export type AskToConnectDecision =
  | 'allow_with_family'
  | 'allow_once_session'
  | 'block'
  | { allow_temporarily: { duration_secs: number } };
export type QuotaDecision = 'cut' | 'continue';

export type SpeedLimitTarget =
  | { scope: 'family'; id: string }
  | { scope: 'executable'; id: string };

export interface SystemSnapshot {
  protocol_version: number;
  service_version: string;
  engine_status: EngineStatus;
  settings: AppSettings;
  active_networks: ActiveNetworkInfo[];
  families: AppFamily[];
  traffic_stats: AppTrafficStats[];
  network_profiles: NetworkProfile[];
  guardrails: CoreGuardrail[];
  recent_activity: ActivityLogEntry[];
  update_block_report: WindowsUpdateBlockReport;
}

export interface TrafficSnapshot {
  timestamp: string;
  total_upload_bps: number;
  total_download_bps: number;
  active_networks: ActiveNetworkInfo[];
  apps: AppTrafficStats[];
  total_session_download_bytes: number;
  total_session_upload_bytes: number;
  total_today_download_bytes: number;
  total_today_upload_bytes: number;
  total_month_download_bytes: number;
  total_month_upload_bytes: number;
}

export interface FirewallStatePayload {
  firewall_mode: FirewallMode;
  warp_dns_guard_enabled: boolean;
  windows_update_block_enabled: boolean;
  wfp_filter_count: number;
  update_block_report: WindowsUpdateBlockReport | null;
}

export interface PanicResetReport {
  firewall_mode: FirewallMode;
  windows_update_restored: WindowsUpdateBlockReport;
  filters_applied: number;
  cleared_session_overrides: number;
  timestamp: string;
}

export interface AskToConnectPrompt {
  prompt_id: string;
  timestamp: string;
  app_id: string;
  family_id: string;
  app_name: string;
  exe_path: string;
  publisher: string | null;
  icon_base64: string | null;
  remote_addr: string;
  remote_port: number;
  protocol: string;
  network_profile_id: string;
  network_name: string;
  family_member_count: number;
  install_dir?: string | null;
  reason?: string;
  is_new_install?: boolean;
  network_capable?: boolean;
}

export interface QuotaAlertPayload {
  alert_id: string;
  timestamp: string;
  profile_id: string;
  profile_name: string;
  period: QuotaPeriod;
  action: QuotaAction;
  bytes_used: number;
  quota_limit_bytes: number;
}

export type IpcRequest =
  | { method: 'ping' }
  | { method: 'get_snapshot' }
  | { method: 'get_snapshot_lite' }
  | { method: 'get_app_icons'; params: { app_ids: string[] } }
  | { method: 'subscribe_events' }
  | { method: 'set_firewall_mode'; params: { mode: FirewallMode } }
  | { method: 'set_update_block'; params: { enabled: boolean } }
  | { method: 'set_warp_dns_guard'; params: { enabled: boolean } }
  | { method: 'panic_reset' }
  | { method: 'set_family_rule'; params: { family_id: string; action: RuleAction; skip_critical?: boolean } }
  | { method: 'set_executable_rule'; params: { exe_id: string; action: RuleAction } }
  | { method: 'set_app_speed_limit'; params: { target: SpeedLimitTarget; limit: SpeedLimitRule } }
  | { method: 'add_manual_app'; params: { exe_path: string; action: RuleAction } }
  | { method: 'scan_apps'; params: { include_icons: boolean } }
  | { method: 'get_traffic_stats' }
  | {
      method: 'get_traffic_history';
      params: {
        app_id: string | null;
        network_profile_id: string | null;
        granularity: HistoryGranularity;
        limit: number;
      };
    }
  | {
      method: 'get_usage_summary';
      params: {
        start_time: string;
        end_time: string;
        network_profile_id: string | null;
        app_id: string | null;
      };
    }
  | { method: 'list_network_profiles' }
  | { method: 'upsert_network_profile'; params: { profile: NetworkProfile } }
  | { method: 'delete_network_profile'; params: { profile_id: string } }
  | {
      method: 'list_activity_logs';
      params: { limit: number; offset: number; event_kind: ActivityEventKind | null };
    }
  | { method: 'clear_activity_logs' }
  | { method: 'respond_ask_to_connect'; params: { prompt_id: string; decision: AskToConnectDecision } }
  | { method: 'dismiss_ask_to_connect'; params: { prompt_id: string } }
  | { method: 'respond_quota_alert'; params: { alert_id: string; profile_id: string; decision: QuotaDecision } }
  | { method: 'get_settings' }
  | { method: 'update_settings'; params: { settings: AppSettings } }
  | { method: 'get_guardrails' }
  | { method: 'get_service_status' }
  | { method: 'set_temporary_allow'; params: { target: SpeedLimitTarget; duration_secs: number } }
  | { method: 'clear_temporary_allow'; params: { target: SpeedLimitTarget } }
  | { method: 'list_timed_allows' }
  | { method: 'list_custom_rules' }
  | { method: 'upsert_custom_rule'; params: { rule: CustomRule } }
  | { method: 'delete_custom_rule'; params: { rule_id: string } }
  | { method: 'list_auto_rules' }
  | { method: 'upsert_auto_rule'; params: { rule: PublisherAutoRule } }
  | { method: 'delete_auto_rule'; params: { rule_id: string } }
  | { method: 'get_dropped_packets'; params: { exclude_inbound?: boolean; limit?: number } }
  | { method: 'clear_dropped_packets' }
  | { method: 'export_config' }
  | { method: 'import_config'; params: { bundle_json: string; dry_run?: boolean } };

export type IpcResponse =
  | { type: 'pong'; data: { version: string; protocol_version: number } }
  | { type: 'subscribed' }
  | { type: 'ok' }
  | { type: 'snapshot'; data: SystemSnapshot }
  | { type: 'app_icons'; data: AppIconEntry[] }
  | { type: 'firewall_state'; data: FirewallStatePayload }
  | { type: 'update_block_result'; data: WindowsUpdateBlockReport }
  | { type: 'panic_reset_result'; data: PanicResetReport }
  | { type: 'app_family'; data: AppFamily }
  | { type: 'optional_app_family'; data: AppFamily | null }
  | { type: 'app_tree'; data: AppFamily[] }
  | { type: 'traffic_stats'; data: TrafficSnapshot }
  | { type: 'traffic_history'; data: TrafficHistoryBucket[] }
  | { type: 'usage_summary'; data: UsageSummaryPayload }
  | { type: 'network_profiles'; data: NetworkProfile[] }
  | { type: 'network_profile'; data: NetworkProfile }
  | { type: 'activity_logs'; data: ActivityLogEntry[] }
  | { type: 'settings'; data: AppSettings }
  | { type: 'guardrails'; data: CoreGuardrail[] }
  | { type: 'engine_status'; data: EngineStatus }
  | { type: 'timed_allows'; data: TimedAllowEntry[] }
  | { type: 'custom_rules'; data: CustomRule[] }
  | { type: 'custom_rule'; data: CustomRule }
  | { type: 'auto_rules'; data: PublisherAutoRule[] }
  | { type: 'auto_rule'; data: PublisherAutoRule }
  | { type: 'dropped_packets'; data: DroppedPacketEvent[] }
  | { type: 'config_export'; data: string }
  | { type: 'config_import_result'; data: ConfigImportReport };

export type IpcEvent =
  | { type: 'traffic_tick'; data: TrafficSnapshot }
  | { type: 'ask_to_connect'; data: AskToConnectPrompt }
  | { type: 'quota_threshold_reached'; data: QuotaAlertPayload }
  | { type: 'quota_auto_cut_applied'; data: QuotaAlertPayload }
  | {
      type: 'network_changed';
      data: { active_networks: ActiveNetworkInfo[]; applied_profile: NetworkProfile };
    }
  | { type: 'activity_logged'; data: ActivityLogEntry }
  | { type: 'settings_changed'; data: AppSettings }
  | { type: 'engine_status_changed'; data: EngineStatus }
  | { type: 'app_tree_updated'; data: AppFamily[] };

export interface ConnectionSnapshot {
  connected: boolean;
  pipe_name: string;
  status_kind: string;
  last_error: string | null;
}

export interface HostServiceDiagnostics {
  elevated: boolean;
  service_installed: boolean;
  service_running: boolean;
  service_binary_path: string | null;
  diagnostic_note: string | null;
}

export interface HostStatusResponse {
  connection: ConnectionSnapshot;
  diagnostics: HostServiceDiagnostics;
  autostart_enabled: boolean;
}

export type ServiceAction =
  | 'install_and_start'
  | 'start'
  | 'console_dev'
  | 'uninstall'
  | 'full_uninstall_app';

export interface PendingAlertsSnapshot {
  ask_prompts: AskToConnectPrompt[];
  quota_alerts: QuotaAlertPayload[];
}

export interface UpdateCheckResult {
  current_version: string;
  latest_version: string;
  update_available: boolean;
  release_title: string;
  release_notes: string;
  published_at: string | null;
  html_url: string;
  asset_name: string | null;
  download_url: string | null;
  asset_size_bytes: number | null;
  expected_sha256: string | null;
}

export interface UpdateProgressPayload {
  stage: 'checking' | 'downloading' | 'verifying' | 'launching' | 'idle' | 'error';
  downloaded_bytes: number;
  total_bytes: number;
  percent: number;
  message: string | null;
}

export interface GlobalShortcutsConfig {
  enabled: boolean;
  toggle_window: string;
  toggle_unblock_all: string;
  toggle_update_block: string;
}

export interface ShortcutBindState {
  shortcut: string;
  active: boolean;
  error: string | null;
}

export interface GlobalShortcutsStatus {
  enabled: boolean;
  toggle_window: ShortcutBindState;
  toggle_unblock_all: ShortcutBindState;
  toggle_update_block: ShortcutBindState;
}

export interface ShortcutActionEvent {
  action: 'toggle_unblock_all' | 'toggle_update_block';
  value: string;
}

export function resolveEffectiveAction(family: AppFamily, exe: AppExecutable): RuleAction {
  let cursor: AppExecutable | undefined = exe;
  let depth = 0;
  while (cursor) {
    if (cursor.action === 'allow' || cursor.action === 'block') {
      return cursor.action;
    }
    if (depth >= family.executables.length) break;
    depth += 1;
    cursor = cursor.parent_exe_id
      ? family.executables.find((item) => item.id === cursor?.parent_exe_id)
      : undefined;
  }
  return family.action === 'allow' ? 'allow' : 'block';
}
