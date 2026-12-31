use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use chrono::{DateTime, Datelike, Duration as ChronoDuration, Timelike, Utc};
use netlock_data::SqliteStore;
use netlock_domain::{
    ActiveNetworkInfo, ActivityEventKind, ActivityLogEntry, AppDiscovery, AppExecutable,
    AppFamily, AppGroupingReason, AppSettings, AppTrafficStats, AskToConnectDecision,
    AutoRuleMatchKind, CoreGuardrail, CustomRule, DEFAULT_UNKNOWN_NETWORK_PROFILE_ID,
    DiscoverySource, DomainError, DomainResult, EngineStatus, FirewallEngine,
    FirewallMode, HistoryGranularity, NetworkProfile, ProcessRole, PublisherAutoRule,
    QuotaDecision, RuleAction, RuleRepository, SettingsRepository, SpeedLimitRule, SpeedLimiter,
    TimedAllowEntry, TrafficHistoryBucket, TrafficMonitor, TrafficPriority, TrafficRepository,
    UpdateBlocker, UpdateSnapshotRepository, WindowsUpdateBlockReport, normalize_windows_path,
    parent_folder, stable_app_id, stable_family_id,
};
use netlock_engine::{
    DroppedPacketStore, OutboundAttemptEvent, WINDOWS_SYSTEM_FAMILY_ID,
    compute_scoped_runtimes_for_families, is_virtual_adapter, pick_primary_adapter,
    resolve_profile_for_adapter, snapshot_running_processes,
};
use netlock_ipc::{
    AppIconEntry, AskToConnectPrompt, ConfigImportReport, FirewallStatePayload, IpcError,
    IpcEvent, IpcRequest, IpcResponse, PROTOCOL_VERSION, PanicResetReport, QuotaAlertPayload,
    SpeedLimitTarget, SystemSnapshot, TrafficSnapshot,
};
use parking_lot::Mutex;
use tokio::sync::broadcast;
use tracing::{info, warn};
use uuid::Uuid;

const ASK_PROMPT_TTL_SECS: i64 = 10 * 60;
const ASK_PROMPT_MAX_PENDING: usize = 64;
const ACTIVITY_LOG_KEEP_LATEST: usize = 10_000;
const NEW_INSTALL_CHECK_INTERVAL_TICKS: u64 = 20;

pub type NewInstallScannerFn =
    Arc<dyn Fn(&HashSet<String>, bool) -> Vec<AppFamily> + Send + Sync>;

#[derive(Debug, Clone)]
struct PendingAskPrompt {
    prompt: AskToConnectPrompt,
    created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct ActiveRuntimeState {
    session_allow_exes: HashSet<String>,
    pending_prompts: HashMap<String, PendingAskPrompt>,
    last_active_profile_id: Option<String>,
    last_update_report: WindowsUpdateBlockReport,
    last_app_bytes: HashMap<String, (u64, u64)>,
    last_net_bytes: HashMap<String, (u64, u64)>,
    last_scoped_allow_exes: Vec<String>,
    last_running_app_ids: HashSet<String>,
    promoted_network_capable_ids: HashSet<String>,
    baseline_ready: bool,
    known_installed_app_ids: HashSet<String>,
    notified_new_install_ids: HashSet<String>,
    usage_day_key: String,
    usage_month_key: String,
    session_upload_bytes: u64,
    session_download_bytes: u64,
    today_upload_bytes: u64,
    today_download_bytes: u64,
    month_upload_bytes: u64,
    month_download_bytes: u64,
    tick_counter: u64,
    last_minute_prune: DateTime<Utc>,
    service_installed: bool,
    timed_allows: HashMap<String, TimedAllowEntry>,
    widget_profile_setting: String,
}

struct LiveScanGuard<'a>(&'a AtomicBool);
impl Drop for LiveScanGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn utc_day_key(now: DateTime<Utc>) -> String {
    now.format("%Y-%m-%d").to_string()
}

fn utc_month_key(now: DateTime<Utc>) -> String {
    now.format("%Y-%m").to_string()
}

fn start_of_utc_day(now: DateTime<Utc>) -> DateTime<Utc> {
    now.with_hour(0)
        .and_then(|d| d.with_minute(0))
        .and_then(|d| d.with_second(0))
        .and_then(|d| d.with_nanosecond(0))
        .unwrap_or(now)
}

fn start_of_utc_month(now: DateTime<Utc>) -> DateTime<Utc> {
    start_of_utc_day(now).with_day(1).unwrap_or_else(|| start_of_utc_day(now))
}

fn ensure_usage_period_rollover(rt: &mut ActiveRuntimeState, now: DateTime<Utc>) {
    let day = utc_day_key(now);
    let month = utc_month_key(now);
    if rt.usage_day_key != day {
        rt.usage_day_key = day;
        rt.today_upload_bytes = 0;
        rt.today_download_bytes = 0;
    }
    if rt.usage_month_key != month {
        rt.usage_month_key = month;
        rt.month_upload_bytes = 0;
        rt.month_download_bytes = 0;
    }
}

const SYSTEM_UNATTRIBUTED_APP_ID: &str = "__netlock_system_unattributed__";

fn strip_family_icons(families: &mut [AppFamily]) {
    for fam in families.iter_mut() {
        fam.icon_base64 = None;
        for exe in &mut fam.executables {
            exe.icon_base64 = None;
        }
    }
}

fn prune_pending_prompts(map: &mut HashMap<String, PendingAskPrompt>, now: DateTime<Utc>) {
    let ttl = ChronoDuration::seconds(ASK_PROMPT_TTL_SECS);
    map.retain(|_, p| now.signed_duration_since(p.created_at) < ttl);
    if map.len() > ASK_PROMPT_MAX_PENDING {
        let mut by_age: Vec<(String, DateTime<Utc>)> = map
            .iter()
            .map(|(k, v)| (k.clone(), v.created_at))
            .collect();
        by_age.sort_by_key(|(_, ts)| *ts);
        let to_remove = by_age.len().saturating_sub(ASK_PROMPT_MAX_PENDING);
        for (key, _) in by_age.into_iter().take(to_remove) {
            map.remove(&key);
        }
    }
}

fn normalize_widget_metric(metric: &str) -> String {
    match metric {
        "today" | "session" | "month" => metric.to_string(),
        _ => "today".to_string(),
    }
}

fn is_notifiable_new_install(exe: &AppExecutable) -> bool {
    !exe.is_system_critical
        && !exe.is_windows_update_component
        && exe.process_role != ProcessRole::OsInfrastructure
        && exe.process_role != ProcessRole::SharedRuntime
}

/// Core application service coordinating domain rules, SQLite persistence, WFP/ETW/WinDivert engines, and IPC events.
pub struct NetLockCoordinator {
    store: Arc<SqliteStore>,
    firewall: Arc<dyn FirewallEngine>,
    traffic: Arc<dyn TrafficMonitor>,
    limiter: Arc<dyn SpeedLimiter>,
    discovery: Arc<dyn AppDiscovery>,
    update_blocker: Arc<dyn UpdateBlocker>,
    new_install_scanner: Option<NewInstallScannerFn>,
    event_tx: broadcast::Sender<IpcEvent>,
    runtime: Mutex<ActiveRuntimeState>,
    /// Serializes state-mutating RPCs so settings/rules/WFP never race out of order.
    op_lock: Mutex<()>,
    live_scan_in_flight: AtomicBool,
    shutting_down: AtomicBool,
    dropped_packets: DroppedPacketStore,
}

impl NetLockCoordinator {
    pub fn new(
        store: Arc<SqliteStore>,
        firewall: Arc<dyn FirewallEngine>,
        traffic: Arc<dyn TrafficMonitor>,
        limiter: Arc<dyn SpeedLimiter>,
        discovery: Arc<dyn AppDiscovery>,
        update_blocker: Arc<dyn UpdateBlocker>,
        service_installed: bool,
    ) -> Self {
        let now = Utc::now();
        let (event_tx, _) = broadcast::channel(512);
        Self {
            store,
            firewall,
            traffic,
            limiter,
            discovery,
            update_blocker,
            new_install_scanner: None,
            event_tx,
            runtime: Mutex::new(ActiveRuntimeState {
                session_allow_exes: HashSet::new(),
                pending_prompts: HashMap::new(),
                last_active_profile_id: None,
                last_update_report: WindowsUpdateBlockReport::default(),
                last_app_bytes: HashMap::new(),
                last_net_bytes: HashMap::new(),
                last_scoped_allow_exes: Vec::new(),
                last_running_app_ids: HashSet::new(),
                promoted_network_capable_ids: HashSet::new(),
                baseline_ready: false,
                known_installed_app_ids: HashSet::new(),
                notified_new_install_ids: HashSet::new(),
                usage_day_key: utc_day_key(now),
                usage_month_key: utc_month_key(now),
                session_upload_bytes: 0,
                session_download_bytes: 0,
                today_upload_bytes: 0,
                today_download_bytes: 0,
                month_upload_bytes: 0,
                month_download_bytes: 0,
                tick_counter: 0,
                last_minute_prune: now,
                service_installed,
                timed_allows: HashMap::new(),
                widget_profile_setting: "all".to_string(),
            }),
            op_lock: Mutex::new(()),
            live_scan_in_flight: AtomicBool::new(false),
            shutting_down: AtomicBool::new(false),
            dropped_packets: DroppedPacketStore::new(),
        }
    }

    pub fn with_new_install_scanner(mut self, scanner: NewInstallScannerFn) -> Self {
        self.new_install_scanner = Some(scanner);
        self
    }

    pub fn request_shutdown(&self) {
        self.shutting_down.store(true, Ordering::Release);
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<IpcEvent> {
        self.event_tx.subscribe()
    }

    /// Records all currently tracked executable IDs as the baseline so existing apps
    /// never trigger "New App Installed" notifications after startup.
    pub fn mark_initial_scan_baseline(&self) {
        let Ok(families) = self.store.list_families() else {
            return;
        };
        let mut rt = self.runtime.lock();
        for fam in families {
            for exe in fam.executables {
                rt.known_installed_app_ids.insert(exe.id.clone());
                rt.notified_new_install_ids.insert(exe.id);
            }
        }
        rt.baseline_ready = true;
    }

    /// Applies persisted policy at service startup, restoring Windows Update if configured mode is `Paused`,
    /// syncing known app families, and seeding persisted usage carryover without double-counting.
    pub fn bootstrap(&self) -> DomainResult<()> {
        let _guard = self.op_lock.lock();
        let settings = self.store.load_settings()?;
        if settings.firewall_mode == FirewallMode::Paused {
            match self.update_blocker.restore_update_services(self.store.as_ref()) {
                Ok(report) => {
                    self.runtime.lock().last_update_report = report;
                }
                Err(err) => {
                    warn!("Bootstrap restore_update_services warning: {err}");
                }
            }
            self.runtime.lock().last_scoped_allow_exes.clear();
            self.traffic
                .sync_enforcement_state(FirewallMode::Paused, HashSet::new(), HashSet::new());
            if let Err(err) = self.firewall.remove_all_filters() {
                warn!("Bootstrap remove_all_filters warning: {err}");
            }
            if let Err(err) = self.limiter.clear_rules() {
                warn!("Bootstrap clear_rules warning: {err}");
            }
            if let Ok(all) = self.store.list_families() {
                self.traffic.sync_known_families(&all);
            }
            self.seed_persisted_usage_locked();
            return Ok(());
        }

        if settings.windows_update_block_enabled {
            match self.update_blocker.enable_update_block(self.store.as_ref()) {
                Ok(report) => {
                    self.runtime.lock().last_update_report = report;
                }
                Err(err) => {
                    warn!("Bootstrap enable_update_block warning (continuing WFP & usage seed): {err}");
                }
            }
        } else if let Ok(snapshots) = self.store.load_wu_snapshots() {
            if snapshots.iter().any(|s| s.blocked_by_netlock) {
                match self.update_blocker.restore_update_services(self.store.as_ref()) {
                    Ok(report) => {
                        self.runtime.lock().last_update_report = report;
                    }
                    Err(err) => {
                        warn!("Bootstrap restore_update_services warning: {err}");
                    }
                }
            }
        }

        let need_rescan =
            self.store.take_v2_rescan_needed() || self.store.list_families()?.is_empty();
        let rescanned = if need_rescan {
            if let Ok(scanned) = self.discovery.scan(false) {
                if !scanned.is_empty() {
                    let _ = self.merge_discovered_families_locked(scanned, false);
                    true
                } else {
                    false
                }
            } else {
                false
            }
        } else {
            false
        };

        if !rescanned {
            if let Ok(all) = self.store.list_families() {
                self.traffic.sync_known_families(&all);
            }
            if let Err(err) = self.reapply_enforcement_locked(&settings) {
                warn!("Bootstrap WFP enforcement warning: {err}");
            }
        }

        self.seed_persisted_usage_locked();
        Ok(())
    }

    fn seed_persisted_usage_locked(&self) {
        let profiles = match self.store.list_network_profiles() {
            Ok(p) => p,
            Err(err) => {
                warn!("Failed loading network profiles for usage seeding: {err}");
                return;
            }
        };
        let active_networks = self.traffic.snapshot_networks();
        let active_profile_id = pick_primary_adapter(&active_networks)
            .and_then(|n| resolve_profile_for_adapter(n, &profiles))
            .map(|p| p.id.clone());

        let now = Utc::now();
        let today_start_utc = start_of_utc_day(now);
        let widget_setting = self
            .store
            .load_settings()
            .map(|s| s.taskbar_widget_network_profile_id)
            .unwrap_or_else(|_| "all".to_string());
        self.reload_period_totals(&widget_setting, active_profile_id.as_deref(), now);

        match self
            .store
            .load_persisted_app_usage(active_profile_id.as_deref(), today_start_utc)
        {
            Ok(seeded) if !seeded.is_empty() => {
                let total_apps = seeded.len();
                self.traffic.seed_persisted_usage(&seeded);
                // Record seeded totals in last_app_bytes before tick #1 so existing SQLite usage
                // is never double-counted while subsequent live deltas are captured accurately.
                let mut rt = self.runtime.lock();
                for s in &seeded {
                    rt.last_app_bytes.insert(
                        s.app_id.clone(),
                        (s.upload_bytes_total, s.download_bytes_total),
                    );
                }
                info!("Seeded persisted usage carryover for {total_apps} applications");
            }
            Ok(_) => {}
            Err(err) => {
                warn!("Failed loading persisted app usage for startup seeding: {err}");
            }
        }
    }

    /// Executes an IPC request cleanly and returns `IpcResponse` or structured `IpcError`.
    pub fn handle_request(&self, req: IpcRequest) -> Result<IpcResponse, IpcError> {
        match req {
            IpcRequest::Ping => Ok(IpcResponse::Pong {
                version: env!("CARGO_PKG_VERSION").to_string(),
                protocol_version: PROTOCOL_VERSION,
            }),
            IpcRequest::SubscribeEvents => Ok(IpcResponse::Subscribed),
            IpcRequest::GetSnapshot => self
                .build_snapshot()
                .map(IpcResponse::Snapshot)
                .map_err(map_err),
            IpcRequest::GetSnapshotLite => self
                .build_snapshot_lite()
                .map(IpcResponse::Snapshot)
                .map_err(map_err),
            IpcRequest::GetAppIcons { app_ids } => self
                .load_app_icons(&app_ids)
                .map(IpcResponse::AppIcons)
                .map_err(map_err),
            IpcRequest::DismissAskToConnect { prompt_id } => {
                self.dismiss_ask_to_connect(&prompt_id);
                Ok(IpcResponse::Ok)
            }
            IpcRequest::SetFirewallMode { mode } => self
                .set_firewall_mode(mode)
                .map(IpcResponse::FirewallState)
                .map_err(map_err),
            IpcRequest::SetUpdateBlock { enabled } => self
                .set_update_block(enabled)
                .map(IpcResponse::UpdateBlockResult)
                .map_err(map_err),
            IpcRequest::SetWarpDnsGuard { enabled } => self
                .set_warp_dns_guard(enabled)
                .map(IpcResponse::FirewallState)
                .map_err(map_err),
            IpcRequest::PanicReset => self
                .panic_reset()
                .map(IpcResponse::PanicResetResult)
                .map_err(map_err),
            IpcRequest::SetFamilyRule {
                family_id,
                action,
                skip_critical,
            } => {
                if skip_critical {
                    self.set_family_rule_skip_critical(&family_id, action)
                } else {
                    self.set_family_rule(&family_id, action)
                }
                .map(IpcResponse::AppFamily)
                .map_err(map_err)
            }
            IpcRequest::SetExecutableRule { exe_id, action } => self
                .set_executable_rule(&exe_id, action)
                .map(IpcResponse::AppFamily)
                .map_err(map_err),
            IpcRequest::SetAppSpeedLimit { target, limit } => self
                .set_speed_limit(target, limit)
                .map(IpcResponse::AppFamily)
                .map_err(map_err),
            IpcRequest::AddManualApp { exe_path, action } => self
                .add_manual_app(&exe_path, action)
                .map(IpcResponse::AppFamily)
                .map_err(map_err),
            IpcRequest::ScanApps { include_icons } => self
                .scan_and_merge_apps(include_icons)
                .map(IpcResponse::AppTree)
                .map_err(map_err),
            IpcRequest::GetTrafficStats => {
                Ok(IpcResponse::TrafficStats(self.build_traffic_snapshot()))
            }
            IpcRequest::GetTrafficHistory {
                app_id,
                network_profile_id,
                granularity,
                limit,
            } => self
                .store
                .query_traffic_history(
                    app_id.as_deref(),
                    network_profile_id.as_deref(),
                    granularity,
                    limit,
                )
                .map(IpcResponse::TrafficHistory)
                .map_err(map_err),
            IpcRequest::GetUsageSummary {
                start_time,
                end_time,
                network_profile_id,
                app_id,
            } => self
                .store
                .query_usage_summary(
                    start_time,
                    end_time,
                    network_profile_id.as_deref(),
                    app_id.as_deref(),
                )
                .map(IpcResponse::UsageSummary)
                .map_err(map_err),
            IpcRequest::ListNetworkProfiles => self
                .store
                .list_network_profiles()
                .map(IpcResponse::NetworkProfiles)
                .map_err(map_err),
            IpcRequest::UpsertNetworkProfile { profile } => self
                .upsert_network_profile(profile)
                .map(IpcResponse::NetworkProfile)
                .map_err(map_err),
            IpcRequest::DeleteNetworkProfile { profile_id } => self
                .delete_network_profile(&profile_id)
                .map(|()| IpcResponse::Ok)
                .map_err(map_err),
            IpcRequest::ListActivityLogs {
                limit,
                offset,
                event_kind,
            } => self
                .store
                .list_activities(limit, offset, event_kind)
                .map(IpcResponse::ActivityLogs)
                .map_err(map_err),
            IpcRequest::ClearActivityLogs => self
                .store
                .clear_activities()
                .map(|()| IpcResponse::Ok)
                .map_err(map_err),
            IpcRequest::RespondAskToConnect {
                prompt_id,
                decision,
            } => self
                .respond_ask_to_connect(&prompt_id, decision)
                .map(IpcResponse::OptionalAppFamily)
                .map_err(map_err),
            IpcRequest::RespondQuotaAlert {
                alert_id,
                profile_id,
                decision,
            } => self
                .respond_quota_alert(&alert_id, &profile_id, decision)
                .map(IpcResponse::NetworkProfile)
                .map_err(map_err),
            IpcRequest::GetSettings => self
                .store
                .load_settings()
                .map(IpcResponse::Settings)
                .map_err(map_err),
            IpcRequest::UpdateSettings { settings } => self
                .update_settings(settings)
                .map(IpcResponse::Settings)
                .map_err(map_err),
            IpcRequest::GetGuardrails => {
                let settings = self.store.load_settings().map_err(map_err)?;
                Ok(IpcResponse::Guardrails(CoreGuardrail::baseline(
                    settings.warp_dns_guard_enabled,
                )))
            }
            IpcRequest::GetServiceStatus => {
                Ok(IpcResponse::EngineStatus(self.current_engine_status()))
            }
            IpcRequest::SetTemporaryAllow {
                target,
                duration_secs,
            } => self
                .set_temporary_allow(target, duration_secs)
                .map(IpcResponse::AppFamily)
                .map_err(map_err),
            IpcRequest::ClearTemporaryAllow { target } => self
                .clear_temporary_allow(target)
                .map(|()| IpcResponse::Ok)
                .map_err(map_err),
            IpcRequest::ListTimedAllows => {
                let mut list: Vec<TimedAllowEntry> = self
                    .runtime
                    .lock()
                    .timed_allows
                    .values()
                    .cloned()
                    .collect();
                list.sort_by(|a, b| a.expires_at.cmp(&b.expires_at));
                Ok(IpcResponse::TimedAllows(list))
            }
            IpcRequest::ListCustomRules => self
                .store
                .list_custom_rules()
                .map(IpcResponse::CustomRules)
                .map_err(map_err),
            IpcRequest::UpsertCustomRule { rule } => self
                .upsert_custom_rule(rule)
                .map(IpcResponse::CustomRule)
                .map_err(map_err),
            IpcRequest::DeleteCustomRule { rule_id } => self
                .delete_custom_rule(&rule_id)
                .map(|()| IpcResponse::Ok)
                .map_err(map_err),
            IpcRequest::ListAutoRules => self
                .store
                .list_auto_rules()
                .map(IpcResponse::AutoRules)
                .map_err(map_err),
            IpcRequest::UpsertAutoRule { rule } => self
                .store
                .upsert_auto_rule(&rule)
                .map(IpcResponse::AutoRule)
                .map_err(map_err),
            IpcRequest::DeleteAutoRule { rule_id } => self
                .store
                .delete_auto_rule(&rule_id)
                .map(|()| IpcResponse::Ok)
                .map_err(map_err),
            IpcRequest::GetDroppedPackets {
                exclude_inbound,
                limit,
            } => Ok(IpcResponse::DroppedPackets(
                self.dropped_packets.list(exclude_inbound, limit),
            )),
            IpcRequest::ClearDroppedPackets => {
                self.dropped_packets.clear();
                Ok(IpcResponse::Ok)
            }
            IpcRequest::ExportConfig => self
                .export_config_json()
                .map(IpcResponse::ConfigExport)
                .map_err(map_err),
            IpcRequest::ImportConfig {
                bundle_json,
                dry_run,
            } => self
                .import_config_json(&bundle_json, dry_run)
                .map(IpcResponse::ConfigImportResult)
                .map_err(map_err),
        }
    }

    pub fn current_engine_status(&self) -> EngineStatus {
        let mut status = self.firewall.status();
        status.etw_active = self.traffic.is_etw_active();
        status.service_running = true;
        status.service_installed = self.runtime.lock().service_installed;
        status
    }

    pub fn load_app_icons(&self, app_ids: &[String]) -> DomainResult<Vec<AppIconEntry>> {
        let pairs = self.store.load_icons_by_ids(app_ids)?;
        Ok(pairs
            .into_iter()
            .map(|(id, icon_base64)| AppIconEntry { id, icon_base64 })
            .collect())
    }

    pub fn dismiss_ask_to_connect(&self, prompt_id: &str) -> bool {
        self.runtime
            .lock()
            .pending_prompts
            .remove(prompt_id)
            .is_some()
    }

    pub fn build_traffic_snapshot(&self) -> TrafficSnapshot {
        let now = Utc::now();
        let apps = self.traffic.snapshot_apps();
        let active_networks = self.traffic.snapshot_networks();
        let has_connected_physical = active_networks
            .iter()
            .any(|n| n.is_connected && !is_virtual_adapter(n));
        let (total_upload_bps, total_download_bps) = if has_connected_physical {
            let app_ul: u64 = apps.iter().map(|a| a.upload_bps).sum();
            let app_dl: u64 = apps.iter().map(|a| a.download_bps).sum();
            let net_ul: u64 = active_networks
                .iter()
                .filter(|n| n.is_connected && !is_virtual_adapter(n))
                .map(|n| n.upload_bps)
                .sum();
            let net_dl: u64 = active_networks
                .iter()
                .filter(|n| n.is_connected && !is_virtual_adapter(n))
                .map(|n| n.download_bps)
                .sum();
            (app_ul.max(net_ul), app_dl.max(net_dl))
        } else {
            (0, 0)
        };
        let (
            total_session_download_bytes,
            total_session_upload_bytes,
            total_today_download_bytes,
            total_today_upload_bytes,
            total_month_download_bytes,
            total_month_upload_bytes,
        ) = {
            let mut rt = self.runtime.lock();
            ensure_usage_period_rollover(&mut rt, now);
            (
                rt.session_download_bytes,
                rt.session_upload_bytes,
                rt.today_download_bytes,
                rt.today_upload_bytes,
                rt.month_download_bytes,
                rt.month_upload_bytes,
            )
        };
        TrafficSnapshot {
            timestamp: now,
            total_upload_bps,
            total_download_bps,
            active_networks,
            apps,
            total_session_download_bytes,
            total_session_upload_bytes,
            total_today_download_bytes,
            total_today_upload_bytes,
            total_month_download_bytes,
            total_month_upload_bytes,
        }
    }

    pub fn build_snapshot(&self) -> DomainResult<SystemSnapshot> {
        let settings = self.store.load_settings()?;
        let mut families = self.store.list_families()?;
        let traffic_stats = self.traffic.snapshot_apps();
        if !families.is_empty() {
            let procs = snapshot_running_processes();
            let _ = compute_scoped_runtimes_for_families(&mut families, &procs);
            self.runtime.lock().last_running_app_ids = Self::collect_running_app_ids(&families);
            Self::apply_effective_network_capability(&mut families, &traffic_stats);
        }
        let network_profiles = self.store.list_network_profiles()?;
        let recent_activity = self.store.list_activities(100, 0, None)?;
        let active_networks = self.traffic.snapshot_networks();
        let update_block_report = self.runtime.lock().last_update_report.clone();

        Ok(SystemSnapshot {
            protocol_version: PROTOCOL_VERSION,
            service_version: env!("CARGO_PKG_VERSION").to_string(),
            engine_status: self.current_engine_status(),
            settings: settings.clone(),
            active_networks,
            families,
            traffic_stats,
            network_profiles,
            guardrails: CoreGuardrail::baseline(settings.warp_dns_guard_enabled),
            recent_activity,
            update_block_report,
        })
    }

    pub fn build_snapshot_lite(&self) -> DomainResult<SystemSnapshot> {
        let mut snap = self.build_snapshot()?;
        strip_family_icons(&mut snap.families);
        Ok(snap)
    }

    pub fn set_firewall_mode(&self, mode: FirewallMode) -> DomainResult<FirewallStatePayload> {
        let _guard = self.op_lock.lock();
        self.set_firewall_mode_locked(mode)
    }

    fn set_firewall_mode_locked(&self, mode: FirewallMode) -> DomainResult<FirewallStatePayload> {
        let mut settings = self.store.load_settings()?;
        let prev_mode = settings.firewall_mode;
        settings.firewall_mode = mode;

        let mut wu_report = None;
        if mode == FirewallMode::Paused {
            // Guarantee FULL atomic restoration when disabling blocking (إيقاف الحظر)
            let restored = self.update_blocker.restore_update_services(self.store.as_ref())?;
            settings.windows_update_block_enabled = false;
            {
                let mut rt = self.runtime.lock();
                rt.last_update_report = restored.clone();
                rt.last_scoped_allow_exes.clear();
            }
            wu_report = Some(restored);
            self.traffic
                .sync_enforcement_state(FirewallMode::Paused, HashSet::new(), HashSet::new());
            self.firewall.remove_all_filters()?;
            self.limiter.clear_rules()?;
        }

        self.store.save_settings(&settings)?;
        let filter_count = if mode == FirewallMode::Paused {
            0
        } else {
            self.reapply_enforcement_locked(&settings)?
        };

        self.log_and_emit(
            ActivityEventKind::ModeChanged,
            None,
            None,
            None,
            format!("Firewall mode switched from {prev_mode:?} to {mode:?}"),
        );
        self.emit(IpcEvent::EngineStatusChanged(self.current_engine_status()));
        self.emit(IpcEvent::SettingsChanged(settings.clone()));

        Ok(FirewallStatePayload {
            firewall_mode: settings.firewall_mode,
            warp_dns_guard_enabled: settings.warp_dns_guard_enabled,
            windows_update_block_enabled: settings.windows_update_block_enabled,
            wfp_filter_count: filter_count,
            update_block_report: wu_report,
        })
    }

    pub fn set_update_block(&self, enabled: bool) -> DomainResult<WindowsUpdateBlockReport> {
        let _guard = self.op_lock.lock();
        self.set_update_block_locked(enabled)
    }

    fn set_update_block_locked(&self, enabled: bool) -> DomainResult<WindowsUpdateBlockReport> {
        let mut settings = self.store.load_settings()?;
        settings.windows_update_block_enabled = enabled;

        let report = if enabled {
            if settings.firewall_mode == FirewallMode::Paused {
                settings.firewall_mode = FirewallMode::WhitelistGuard;
            }
            self.update_blocker.enable_update_block(self.store.as_ref())?
        } else {
            self.update_blocker.restore_update_services(self.store.as_ref())?
        };

        self.runtime.lock().last_update_report = report.clone();
        self.store.save_settings(&settings)?;
        if let Err(err) = self.reapply_enforcement_locked(&settings) {
            warn!("WFP reapply after update block toggle warning: {err}");
        }

        self.log_and_emit(
            if enabled {
                ActivityEventKind::UpdateBlocked
            } else {
                ActivityEventKind::ServiceStateChanged
            },
            None,
            None,
            None,
            if enabled {
                "Windows Update blocker enabled (atomic snapshot stored)".into()
            } else {
                "Windows Update blocker disabled & services restored from snapshot".into()
            },
        );
        self.emit(IpcEvent::SettingsChanged(settings));
        Ok(report)
    }

    pub fn set_warp_dns_guard(&self, enabled: bool) -> DomainResult<FirewallStatePayload> {
        let _guard = self.op_lock.lock();
        let mut settings = self.store.load_settings()?;
        settings.warp_dns_guard_enabled = enabled;
        self.store.save_settings(&settings)?;
        let count = self.reapply_enforcement_locked(&settings)?;
        self.emit(IpcEvent::SettingsChanged(settings.clone()));
        Ok(FirewallStatePayload {
            firewall_mode: settings.firewall_mode,
            warp_dns_guard_enabled: settings.warp_dns_guard_enabled,
            windows_update_block_enabled: settings.windows_update_block_enabled,
            wfp_filter_count: count,
            update_block_report: None,
        })
    }

    /// Restores default safe configuration (WhitelistGuard ON, Update services atomically restored,
    /// clears quota cuts & session permits, retains Core Guardrails).
    pub fn panic_reset(&self) -> DomainResult<PanicResetReport> {
        let _guard = self.op_lock.lock();
        let mut settings = self.store.load_settings()?;
        settings.firewall_mode = FirewallMode::WhitelistGuard;
        settings.warp_dns_guard_enabled = true;
        settings.windows_update_block_enabled = false;

        let wu_report = self.update_blocker.restore_update_services(self.store.as_ref())?;
        let cleared_session = {
            let mut rt = self.runtime.lock();
            let count = rt.session_allow_exes.len();
            rt.session_allow_exes.clear();
            rt.pending_prompts.clear();
            rt.last_update_report = wu_report.clone();
            count
        };

        // Clear any active quota cuts so user regains clean default network state
        let mut cleared_any_profile = false;
        for mut profile in self.store.list_network_profiles()? {
            if profile.quota_cut_active || profile.quota_continued_until.is_some() {
                profile.quota_cut_active = false;
                profile.quota_continued_until = None;
                self.store.upsert_network_profile(&profile)?;
                cleared_any_profile = true;
            }
        }
        if cleared_any_profile {
            if let Ok(profiles) = self.store.list_network_profiles() {
                self.traffic.update_profiles(profiles);
            }
        }

        self.store.save_settings(&settings)?;
        self.limiter.clear_rules()?;
        let filters_applied = self.reapply_enforcement_locked(&settings)?;

        let now = Utc::now();
        self.log_and_emit(
            ActivityEventKind::PanicReset,
            None,
            None,
            None,
            "Restore Default (Panic Reset) executed: Whitelist Guard active, Windows Update services restored".into(),
        );
        self.emit(IpcEvent::EngineStatusChanged(self.current_engine_status()));
        self.emit(IpcEvent::SettingsChanged(settings.clone()));

        Ok(PanicResetReport {
            firewall_mode: settings.firewall_mode,
            windows_update_restored: wu_report,
            filters_applied,
            cleared_session_overrides: cleared_session,
            timestamp: now,
        })
    }

    pub fn set_family_rule(&self, family_id: &str, action: RuleAction) -> DomainResult<AppFamily> {
        let _guard = self.op_lock.lock();
        self.set_family_rule_locked(family_id, action)
    }

    /// Applies `action` to every non-critical executable in `family_id` while strictly
    /// preserving `RuleAction::Allow` on `is_system_critical` OS auth binaries (e.g. `lsass.exe`).
    pub fn set_family_rule_skip_critical(
        &self,
        family_id: &str,
        action: RuleAction,
    ) -> DomainResult<AppFamily> {
        let _guard = self.op_lock.lock();
        if action == RuleAction::Inherit {
            return Err(DomainError::Validation(
                "AppFamily root action must be Allow or Block".into(),
            ));
        }
        let mut family = self
            .store
            .get_family(family_id)?
            .ok_or_else(|| DomainError::NotFound(format!("family {family_id}")))?;
        let has_critical = family.executables.iter().any(|e| e.is_system_critical);
        if !has_critical {
            return self.set_family_rule_locked(family_id, action);
        }
        family.action = action;
        for exe in &mut family.executables {
            if exe.is_system_critical {
                exe.action = RuleAction::Allow;
            } else {
                exe.action = action;
                if action == RuleAction::Allow {
                    exe.network_capable = true;
                }
            }
        }
        self.store.upsert_family(&family)?;
        let settings = self.store.load_settings()?;
        if let Err(err) = self.reapply_enforcement_locked(&settings) {
            warn!("WFP reapply after set_family_rule_skip_critical warning: {err}");
        }
        self.hydrate_family_runtime(&mut family);
        self.log_and_emit(
            if action == RuleAction::Allow {
                ActivityEventKind::ConnectionAllowed
            } else {
                ActivityEventKind::ConnectionBlocked
            },
            None,
            Some(family.name.clone()),
            None,
            format!(
                "Family '{}' non-critical executables set to {:?} (system-critical preserved)",
                family.name, action
            ),
        );
        Ok(family)
    }

    fn set_family_rule_locked(
        &self,
        family_id: &str,
        action: RuleAction,
    ) -> DomainResult<AppFamily> {
        if action == RuleAction::Inherit {
            return Err(DomainError::Validation(
                "AppFamily root action must be Allow or Block".into(),
            ));
        }
        let mut family = self
            .store
            .get_family(family_id)?
            .ok_or_else(|| DomainError::NotFound(format!("family {family_id}")))?;
        if action == RuleAction::Block {
            if let Some(critical) = family.executables.iter().find(|e| e.is_system_critical) {
                return Err(DomainError::ImmutableGuardrail(critical.name.clone()));
            }
        }
        family.action = action;
        let mut updated_root = false;
        for exe in &mut family.executables {
            if exe.action != RuleAction::Block && exe.action != RuleAction::Allow {
                exe.action = RuleAction::Inherit;
            }
            if exe.parent_exe_id.is_none() && exe.grouping_reason == AppGroupingReason::Root {
                exe.action = action;
                updated_root = true;
            }
            if action == RuleAction::Allow {
                exe.network_capable = true;
            }
        }
        if !updated_root {
            if let Some(first) = family.executables.first_mut() {
                first.action = action;
            }
        }
        self.store.upsert_family(&family)?;
        let settings = self.store.load_settings()?;
        if let Err(err) = self.reapply_enforcement_locked(&settings) {
            warn!("WFP reapply after set_family_rule warning: {err}");
        }
        self.hydrate_family_runtime(&mut family);
        self.log_and_emit(
            if action == RuleAction::Allow {
                ActivityEventKind::ConnectionAllowed
            } else {
                ActivityEventKind::ConnectionBlocked
            },
            None,
            Some(family.name.clone()),
            None,
            format!("Family '{}' rule set to {:?}", family.name, action),
        );
        Ok(family)
    }

    pub fn set_executable_rule(&self, exe_id: &str, action: RuleAction) -> DomainResult<AppFamily> {
        let _guard = self.op_lock.lock();
        self.set_executable_rule_locked(exe_id, action)
    }

    fn set_executable_rule_locked(
        &self,
        exe_id: &str,
        action: RuleAction,
    ) -> DomainResult<AppFamily> {
        let families = self.store.list_families()?;
        let mut target = families
            .into_iter()
            .find(|f| f.executables.iter().any(|e| e.id == exe_id))
            .ok_or_else(|| DomainError::NotFound(format!("executable {exe_id}")))?;

        let (is_critical, exe_name) = {
            let exe = target
                .executables
                .iter()
                .find(|e| e.id == exe_id)
                .ok_or_else(|| DomainError::NotFound(format!("executable {exe_id}")))?;
            (exe.is_system_critical, exe.name.clone())
        };

        if let Some(exe) = target.executables.iter_mut().find(|e| e.id == exe_id) {
            exe.action = action;
        }
        // Guard both direct Block AND Inherit resolving to Block via family/parent!
        if is_critical && target.effective_action_for(exe_id) == RuleAction::Block {
            return Err(DomainError::ImmutableGuardrail(exe_name));
        }
        if action == RuleAction::Allow {
            if let Some(exe) = target.executables.iter_mut().find(|e| e.id == exe_id) {
                exe.network_capable = true;
            }
        }

        self.store.upsert_family(&target)?;
        let settings = self.store.load_settings()?;
        if let Err(err) = self.reapply_enforcement_locked(&settings) {
            warn!("WFP reapply after set_executable_rule warning: {err}");
        }
        self.hydrate_family_runtime(&mut target);
        self.log_and_emit(
            if action == RuleAction::Allow {
                ActivityEventKind::ConnectionAllowed
            } else {
                ActivityEventKind::ConnectionBlocked
            },
            Some(exe_id.to_string()),
            Some(exe_name.clone()),
            None,
            format!("Executable '{exe_name}' rule set to {action:?}"),
        );
        Ok(target)
    }

    pub fn set_speed_limit(
        &self,
        target: SpeedLimitTarget,
        limit: SpeedLimitRule,
    ) -> DomainResult<AppFamily> {
        let _guard = self.op_lock.lock();
        let mut family = match &target {
            SpeedLimitTarget::Family(fid) => self
                .store
                .get_family(fid)?
                .ok_or_else(|| DomainError::NotFound(format!("family {fid}")))?,
            SpeedLimitTarget::Executable(eid) => self
                .store
                .list_families()?
                .into_iter()
                .find(|f| f.executables.iter().any(|e| &e.id == eid))
                .ok_or_else(|| DomainError::NotFound(format!("executable {eid}")))?,
        };

        match &target {
            SpeedLimitTarget::Family(_) => {
                if limit.is_active() || limit.priority != TrafficPriority::Normal {
                    for exe in &mut family.executables {
                        exe.network_capable = true;
                    }
                }
                family.speed_limit = limit;
            }
            SpeedLimitTarget::Executable(eid) => {
                if let Some(exe) = family.executables.iter_mut().find(|e| &e.id == eid) {
                    if limit.is_active() || limit.priority != TrafficPriority::Normal {
                        exe.network_capable = true;
                    }
                    exe.speed_limit = limit;
                }
            }
        }
        self.store.upsert_family(&family)?;
        let settings = self.store.load_settings()?;
        if let Err(err) = self.reapply_enforcement_locked(&settings) {
            warn!("WFP reapply after set_speed_limit warning: {err}");
        }
        self.hydrate_family_runtime(&mut family);
        Ok(family)
    }

    pub fn add_manual_app(&self, exe_path: &str, action: RuleAction) -> DomainResult<AppFamily> {
        let _guard = self.op_lock.lock();
        let norm = normalize_windows_path(exe_path);
        if norm.is_empty() || !norm.ends_with(".exe") {
            return Err(DomainError::InvalidPath(format!(
                "expected .exe path, got '{exe_path}'"
            )));
        }
        let path_obj = Path::new(&norm);
        if !path_obj.is_absolute() || !path_obj.is_file() {
            return Err(DomainError::InvalidPath(format!(
                "executable file does not exist: '{norm}'"
            )));
        }
        self.upsert_app_rule_locked(&norm, action)
    }

    fn upsert_app_rule_locked(&self, norm: &str, action: RuleAction) -> DomainResult<AppFamily> {
        let now = Utc::now();
        let folder = parent_folder(norm);
        let fam_id = stable_family_id(None, &folder);
        let exe_id = stable_app_id(norm);
        let name = Path::new(norm)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| norm.to_string());

        let mut family = match self.store.get_family(&fam_id)? {
            Some(existing) => existing,
            None => AppFamily {
                id: fam_id.clone(),
                name: name.clone(),
                publisher: None,
                publisher_verified: false,
                install_root: folder.clone(),
                icon_base64: None,
                action: if action == RuleAction::Inherit {
                    RuleAction::Block
                } else {
                    action
                },
                speed_limit: SpeedLimitRule::default(),
                executables: Vec::new(),
                scoped_runtimes: Vec::new(),
                is_system_group: false,
            },
        };

        if let Some(existing_exe) = family.executables.iter_mut().find(|e| e.id == exe_id) {
            let is_critical = existing_exe.is_system_critical;
            let exe_name = existing_exe.name.clone();
            existing_exe.action = action;
            existing_exe.network_capable = true;
            existing_exe.last_seen_at = now;
            if is_critical && family.effective_action_for(&exe_id) == RuleAction::Block {
                return Err(DomainError::ImmutableGuardrail(exe_name));
            }
        } else {
            family.executables.push(AppExecutable {
                id: exe_id,
                family_id: fam_id,
                name,
                exe_path: norm.to_string(),
                install_dir: folder,
                publisher: None,
                publisher_verified: false,
                product_name: None,
                version: None,
                icon_base64: None,
                action,
                speed_limit: SpeedLimitRule::default(),
                grouping_reason: AppGroupingReason::Root,
                parent_exe_id: None,
                active_pids: vec![],
                is_running: false,
                is_system_critical: false,
                is_windows_update_component: false,
                discovery_source: DiscoverySource::Manual,
                process_role: ProcessRole::Application,
                partial_guardrail_note: None,
                network_capable: true,
                first_seen_at: now,
                last_seen_at: now,
            });
        }

        self.store.upsert_family(&family)?;
        if let Ok(all) = self.store.list_families() {
            self.traffic.sync_known_families(&all);
        }
        let settings = self.store.load_settings()?;
        if let Err(err) = self.reapply_enforcement_locked(&settings) {
            warn!("WFP reapply after upsert_app_rule warning: {err}");
        }
        self.hydrate_family_runtime(&mut family);
        Ok(family)
    }

    fn collect_running_app_ids(families: &[AppFamily]) -> HashSet<String> {
        families
            .iter()
            .flat_map(|f| f.executables.iter())
            .filter(|e| e.is_running)
            .map(|e| e.id.clone())
            .collect()
    }

    fn apply_effective_network_capability(
        families: &mut [AppFamily],
        traffic_stats: &[AppTrafficStats],
    ) {
        let active_net_ids: HashSet<&str> = traffic_stats
            .iter()
            .filter(|s| {
                s.upload_bytes_total > 0
                    || s.download_bytes_total > 0
                    || s.active_connections > 0
                    || s.blocked_attempt_bytes > 0
            })
            .map(|s| s.app_id.as_str())
            .collect();

        for fam in families.iter_mut() {
            let fam_override = fam.action == RuleAction::Allow
                || fam.speed_limit.is_active()
                || fam.speed_limit.priority != TrafficPriority::Normal;
            for exe in &mut fam.executables {
                if !exe.network_capable
                    && (fam_override
                        || exe.action == RuleAction::Allow
                        || exe.speed_limit.is_active()
                        || exe.speed_limit.priority != TrafficPriority::Normal
                        || active_net_ids.contains(exe.id.as_str()))
                {
                    exe.network_capable = true;
                }
            }
        }
    }

    fn promote_runtime_network_capable(&self, candidate_ids: &[String]) {
        if candidate_ids.is_empty() {
            return;
        }
        let fresh_ids: Vec<String> = {
            let mut rt = self.runtime.lock();
            candidate_ids
                .iter()
                .filter(|id| rt.promoted_network_capable_ids.insert((*id).clone()))
                .cloned()
                .collect()
        };
        for app_id in fresh_ids {
            let _ = self.store.promote_executable_network_capable(&app_id);
        }
    }

    fn hydrate_family_runtime(&self, family: &mut AppFamily) {
        let procs = snapshot_running_processes();
        let _ = compute_scoped_runtimes_for_families(std::slice::from_mut(family), &procs);
        let traffic_stats = self.traffic.snapshot_apps();
        Self::apply_effective_network_capability(std::slice::from_mut(family), &traffic_stats);
    }

    fn emit_app_tree_updated(&self, mut families: Vec<AppFamily>) {
        // Keep IPC broadcasts lightweight; UI fetches & caches icons lazily via GetAppIcons.
        strip_family_icons(&mut families);
        self.emit(IpcEvent::AppTreeUpdated(families));
    }

    fn merge_discovered_families_locked(
        &self,
        mut scanned: Vec<AppFamily>,
        preserve_existing_names: bool,
    ) -> DomainResult<Vec<AppFamily>> {
        let existing = self.store.list_families()?;
        let mut existing_fams: HashMap<String, AppFamily> = HashMap::new();
        let mut existing_exes: HashMap<String, AppExecutable> = HashMap::new();
        for fam in existing {
            for exe in &fam.executables {
                existing_exes.insert(exe.id.clone(), exe.clone());
            }
            existing_fams.insert(fam.id.clone(), fam);
        }

        let preserved_overrides = self.store.load_preserved_overrides().unwrap_or_default();
        let auto_rules = self.store.list_auto_rules().unwrap_or_default();
        let mut consumed_override_paths = Vec::new();

        for fam in &mut scanned {
            let fam_already_has_root = existing_fams
                .get(&fam.id)
                .is_some_and(|prev| !prev.executables.is_empty());
            if let Some(prev_fam) = existing_fams.get(&fam.id) {
                fam.action = prev_fam.action;
                fam.speed_limit = prev_fam.speed_limit.clone();
                fam.is_system_group |= prev_fam.is_system_group;
                if fam.id == WINDOWS_SYSTEM_FAMILY_ID {
                    fam.is_system_group = true;
                    fam.name = "Windows System".to_string();
                } else if preserve_existing_names && !prev_fam.name.trim().is_empty() {
                    fam.name = prev_fam.name.clone();
                }
                if fam.publisher.is_none() {
                    fam.publisher = prev_fam.publisher.clone();
                }
                if !fam.publisher_verified {
                    fam.publisher_verified = prev_fam.publisher_verified;
                }
                if fam.icon_base64.is_none() {
                    fam.icon_base64 = prev_fam.icon_base64.clone();
                }
            }
            for exe in &mut fam.executables {
                if let Some(prev_exe) = existing_exes.get(&exe.id) {
                    exe.action = prev_exe.action;
                    exe.speed_limit = prev_exe.speed_limit.clone();
                    exe.network_capable |= prev_exe.network_capable;
                    exe.first_seen_at = prev_exe.first_seen_at;
                    if preserve_existing_names {
                        exe.grouping_reason = prev_exe.grouping_reason.clone();
                    }
                } else {
                    let norm_exe = normalize_windows_path(&exe.exe_path);
                    if let Some((saved_act, saved_limit)) = preserved_overrides.get(&norm_exe) {
                        exe.action = *saved_act;
                        exe.speed_limit = saved_limit.clone();
                        if !existing_fams.contains_key(&fam.id)
                            && exe.grouping_reason == AppGroupingReason::Root
                        {
                            fam.action = if *saved_act == RuleAction::Inherit {
                                RuleAction::Block
                            } else {
                                *saved_act
                            };
                            if saved_limit.is_active() {
                                fam.speed_limit = saved_limit.clone();
                            }
                        }
                        consumed_override_paths.push(norm_exe);
                    } else if let Some(rule) = auto_rules.iter().find(|r| {
                        r.enabled
                            && matches!(r.action, RuleAction::Allow | RuleAction::Block)
                            && match r.match_kind {
                                AutoRuleMatchKind::Publisher => {
                                    exe.publisher_verified
                                        && exe.publisher.as_deref().is_some_and(|p| {
                                            p.to_ascii_lowercase()
                                                .contains(&r.pattern.trim().to_ascii_lowercase())
                                        })
                                }
                                AutoRuleMatchKind::Folder => {
                                    let pat = normalize_windows_path(&r.pattern);
                                    !pat.is_empty() && norm_exe.starts_with(&pat)
                                }
                            }
                    }) {
                        exe.action = rule.action;
                        if !existing_fams.contains_key(&fam.id)
                            && exe.grouping_reason == AppGroupingReason::Root
                        {
                            fam.action = rule.action;
                        }
                    } else if preserve_existing_names
                        && fam_already_has_root
                        && exe.grouping_reason == AppGroupingReason::Root
                    {
                        // New helper attaching to an already-tracked family must inherit rather than replace Root.
                        exe.action = RuleAction::Inherit;
                        if exe.parent_exe_id.is_none() {
                            exe.grouping_reason = AppGroupingReason::SameInstallFolder;
                        }
                    }
                }
            }
        }

        self.store.upsert_families(&scanned)?;
        if !consumed_override_paths.is_empty() {
            let _ = self.store.delete_preserved_overrides(&consumed_override_paths);
        }
        let mut all = self.store.list_families()?;
        let traffic_stats = self.traffic.snapshot_apps();
        if !all.is_empty() {
            let procs = snapshot_running_processes();
            let _ = compute_scoped_runtimes_for_families(&mut all, &procs);
            self.runtime.lock().last_running_app_ids = Self::collect_running_app_ids(&all);
            Self::apply_effective_network_capability(&mut all, &traffic_stats);
        }
        self.traffic.sync_known_families(&all);
        let settings = self.store.load_settings()?;
        if let Err(err) = self.reapply_enforcement_locked(&settings) {
            warn!("WFP reapply after app merge warning: {err}");
        }
        self.emit_app_tree_updated(all.clone());
        Ok(all)
    }

    /// Scans apps via `AppDiscovery` and merges persisted user decisions (Allow/Block/SpeedLimit) safely!
    pub fn scan_and_merge_apps(&self, include_icons: bool) -> DomainResult<Vec<AppFamily>> {
        if self.shutting_down.load(Ordering::Acquire) {
            return self.store.list_families();
        }
        let scanned = self.discovery.scan(include_icons)?;
        if self.shutting_down.load(Ordering::Acquire) {
            return self.store.list_families();
        }
        let _guard = self.op_lock.lock();
        let all = self.merge_discovered_families_locked(scanned, false)?;
        let mut rt = self.runtime.lock();
        if !rt.baseline_ready {
            for fam in &all {
                for exe in &fam.executables {
                    rt.known_installed_app_ids.insert(exe.id.clone());
                    rt.notified_new_install_ids.insert(exe.id.clone());
                }
            }
            rt.baseline_ready = true;
        }
        Ok(all)
    }

    /// Checks live running processes for executables not yet in DB, registers them safely, and reapplies WFP.
    pub fn discover_new_running_apps(&self) -> DomainResult<bool> {
        if self.shutting_down.load(Ordering::Acquire) {
            return Ok(false);
        }
        if self
            .live_scan_in_flight
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return Ok(false);
        }
        let _scan_guard = LiveScanGuard(&self.live_scan_in_flight);

        let existing = self.store.list_families()?;
        let mut known_ids = HashSet::new();
        for fam in existing {
            for exe in fam.executables {
                known_ids.insert(exe.id);
            }
        }

        let missing = self.discovery.scan_running_missing(&known_ids, true)?;
        if missing.is_empty() || self.shutting_down.load(Ordering::Acquire) {
            return Ok(false);
        }

        let _guard = self.op_lock.lock();
        let _ = self.merge_discovered_families_locked(missing, true)?;
        Ok(true)
    }

    /// Runs the fast installed-app delta scan and emits `AskToConnect` (`reason = "new_install"`)
    /// plus `ActivityEventKind::NewAppInstalled` for genuinely newly installed apps after baseline capture.
    pub fn discover_newly_installed_apps(
        &self,
        active_net: Option<&ActiveNetworkInfo>,
        active_profile: &NetworkProfile,
        now: DateTime<Utc>,
    ) -> DomainResult<usize> {
        let Some(scanner) = self.new_install_scanner.as_ref() else {
            return Ok(0);
        };
        if self.shutting_down.load(Ordering::Acquire) {
            return Ok(0);
        }
        if self
            .live_scan_in_flight
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return Ok(0);
        }
        let _scan_guard = LiveScanGuard(&self.live_scan_in_flight);

        let existing = self.store.list_families()?;
        let mut existing_db_ids = HashSet::new();
        for fam in existing {
            for exe in fam.executables {
                existing_db_ids.insert(exe.id);
            }
        }

        let (baseline_ready, mut known_ids) = {
            let rt = self.runtime.lock();
            (rt.baseline_ready, rt.known_installed_app_ids.clone())
        };
        known_ids.extend(existing_db_ids.iter().cloned());

        if !baseline_ready {
            let initial_candidates = scanner(&HashSet::new(), false);
            let mut rt = self.runtime.lock();
            rt.known_installed_app_ids.extend(existing_db_ids);
            let known_snapshot = rt.known_installed_app_ids.clone();
            rt.notified_new_install_ids.extend(known_snapshot);
            for fam in initial_candidates {
                for exe in fam.executables {
                    rt.known_installed_app_ids.insert(exe.id.clone());
                    rt.notified_new_install_ids.insert(exe.id);
                }
            }
            rt.baseline_ready = true;
            return Ok(0);
        }

        let new_families = scanner(&known_ids, true);
        if new_families.is_empty() || self.shutting_down.load(Ordering::Acquire) {
            return Ok(0);
        }

        let notified_snapshot = self.runtime.lock().notified_new_install_ids.clone();
        let mut to_notify: Vec<(AppFamily, AppExecutable)> = Vec::new();
        let mut all_seen_ids = Vec::new();
        for fam in &new_families {
            for exe in &fam.executables {
                all_seen_ids.push(exe.id.clone());
                if !existing_db_ids.contains(&exe.id)
                    && !notified_snapshot.contains(&exe.id)
                    && is_notifiable_new_install(exe)
                {
                    to_notify.push((fam.clone(), exe.clone()));
                }
            }
        }

        let merged_all = {
            let _guard = self.op_lock.lock();
            if self.shutting_down.load(Ordering::Acquire) {
                return Ok(0);
            }
            self.merge_discovered_families_locked(new_families, true)?
        };

        {
            let mut rt = self.runtime.lock();
            rt.known_installed_app_ids.extend(all_seen_ids);
        }

        let net_name = active_net
            .map(|n| n.ssid.clone().unwrap_or_else(|| n.friendly_name.clone()))
            .unwrap_or_else(|| active_profile.name.clone());

        let mut emitted = 0usize;
        for (fam, exe) in to_notify {
            let prompt_id = Uuid::new_v4().to_string();
            let norm_exe = normalize_windows_path(&exe.exe_path);
            let app_name = if exe.name.trim().is_empty() {
                fam.name.clone()
            } else {
                exe.name.clone()
            };
            let member_count = merged_all
                .iter()
                .find(|f| f.id == fam.id)
                .map(|f| f.executables.len())
                .unwrap_or_else(|| fam.executables.len().max(1));

            let prompt = AskToConnectPrompt {
                prompt_id: prompt_id.clone(),
                timestamp: now,
                app_id: exe.id.clone(),
                family_id: fam.id.clone(),
                app_name: app_name.clone(),
                exe_path: norm_exe.clone(),
                publisher: exe.publisher.clone().or_else(|| fam.publisher.clone()),
                icon_base64: exe.icon_base64.clone().or_else(|| fam.icon_base64.clone()),
                remote_addr: String::new(),
                remote_port: 0,
                protocol: "INSTALL".to_string(),
                network_profile_id: active_profile.id.clone(),
                network_name: net_name.clone(),
                family_member_count: member_count,
                install_dir: Some(exe.install_dir.clone()),
                reason: "new_install".to_string(),
                is_new_install: true,
                network_capable: exe.network_capable,
            };

            let should_emit = {
                let mut rt = self.runtime.lock();
                prune_pending_prompts(&mut rt.pending_prompts, now);
                if rt.notified_new_install_ids.insert(exe.id.clone()) {
                    rt.pending_prompts.insert(
                        prompt_id,
                        PendingAskPrompt {
                            prompt: prompt.clone(),
                            created_at: now,
                        },
                    );
                    true
                } else {
                    false
                }
            };
            if !should_emit {
                continue;
            }

            self.log_entry_and_emit(ActivityLogEntry {
                id: 0,
                timestamp: now,
                event_kind: ActivityEventKind::NewAppInstalled,
                app_id: Some(exe.id),
                app_name: Some(app_name.clone()),
                exe_path: Some(norm_exe),
                network_profile_id: Some(active_profile.id.clone()),
                remote_addr: None,
                remote_port: None,
                protocol: Some("INSTALL".to_string()),
                details: format!("New application installed: '{app_name}' ({})", exe.install_dir),
            });
            self.emit(IpcEvent::AskToConnect(prompt));
            emitted += 1;
        }
        Ok(emitted)
    }

    pub fn upsert_network_profile(&self, profile: NetworkProfile) -> DomainResult<NetworkProfile> {
        let (is_active_primary, active_nets) = {
            let _guard = self.op_lock.lock();
            self.store.upsert_network_profile(&profile)?;
            let profiles = self.store.list_network_profiles()?;
            self.traffic.update_profiles(profiles.clone());
            let active_nets = self.traffic.snapshot_networks();
            let is_active = pick_primary_adapter(&active_nets)
                .and_then(|n| resolve_profile_for_adapter(n, &profiles))
                .is_some_and(|p| p.id == profile.id);
            if is_active {
                self.sync_active_profile_enforcement_locked(&profile, false);
            } else {
                let settings = self.store.load_settings()?;
                if let Err(err) = self.reapply_enforcement_locked(&settings) {
                    warn!("WFP reapply after upsert_network_profile warning: {err}");
                }
            }
            (is_active, active_nets)
        };

        if is_active_primary {
            self.emit(IpcEvent::NetworkChanged {
                active_networks: active_nets,
                applied_profile: profile.clone(),
            });
        }
        Ok(profile)
    }

    pub fn delete_network_profile(&self, profile_id: &str) -> DomainResult<()> {
        let _guard = self.op_lock.lock();
        let prev_profiles = self.store.list_network_profiles()?;
        let active_nets = self.traffic.snapshot_networks();
        let active_before = pick_primary_adapter(&active_nets)
            .and_then(|n| resolve_profile_for_adapter(n, &prev_profiles))
            .map(|p| p.id.clone());
        let was_active = active_before.as_deref() == Some(profile_id)
            || self.runtime.lock().last_active_profile_id.as_deref() == Some(profile_id);

        self.store.delete_network_profile(profile_id)?;
        let remaining = self.store.list_network_profiles()?;
        self.traffic.update_profiles(remaining);
        if was_active {
            let settings = self.store.load_settings()?;
            if let Err(err) = self.reapply_enforcement_locked(&settings) {
                warn!("WFP reapply after delete_network_profile warning: {err}");
            }
        }
        Ok(())
    }

    fn sync_active_profile_enforcement_locked(
        &self,
        active_profile: &NetworkProfile,
        is_first_observation: bool,
    ) {
        let Ok(cur_settings) = self.store.load_settings() else {
            return;
        };

        if is_first_observation {
            // Avoid clobbering user's persisted global Paused mode or Windows Update block toggle on boot.
            // Only apply explicit non-default profile auto_switch_mode when currently active (not Paused).
            if active_profile.is_default_unknown_policy
                || active_profile.id == DEFAULT_UNKNOWN_NETWORK_PROFILE_ID
                || cur_settings.firewall_mode == FirewallMode::Paused
            {
                return;
            }
            if let Some(auto_mode) = active_profile.auto_switch_mode {
                if cur_settings.firewall_mode != auto_mode {
                    let _ = self.set_firewall_mode_locked(auto_mode);
                }
            }
            return;
        }

        let desired_mode = active_profile
            .auto_switch_mode
            .unwrap_or(cur_settings.firewall_mode);
        if desired_mode != FirewallMode::Paused
            && active_profile.update_block_enabled != cur_settings.windows_update_block_enabled
        {
            let _ = self.set_update_block_locked(active_profile.update_block_enabled);
        }
        if let Some(auto_mode) = active_profile.auto_switch_mode {
            if let Ok(latest) = self.store.load_settings() {
                if latest.firewall_mode != auto_mode {
                    let _ = self.set_firewall_mode_locked(auto_mode);
                }
            }
        }
    }

    pub fn respond_ask_to_connect(
        &self,
        prompt_id: &str,
        decision: AskToConnectDecision,
    ) -> DomainResult<Option<AppFamily>> {
        let _guard = self.op_lock.lock();
        let now = Utc::now();
        let p = {
            let mut rt = self.runtime.lock();
            prune_pending_prompts(&mut rt.pending_prompts, now);
            rt.pending_prompts
                .get(prompt_id)
                .map(|pending| pending.prompt.clone())
                .ok_or_else(|| DomainError::NotFound(format!("ask prompt {prompt_id}")))?
        };

        let result_family = match decision {
            AskToConnectDecision::AllowWithFamily => {
                if self.store.get_family(&p.family_id)?.is_some() {
                    Some(self.set_family_rule_locked(&p.family_id, RuleAction::Allow)?)
                } else {
                    Some(self.upsert_app_rule_locked(&normalize_windows_path(&p.exe_path), RuleAction::Allow)?)
                }
            }
            AskToConnectDecision::AllowOnceSession => {
                let norm = normalize_windows_path(&p.exe_path);
                let prev_present = self.runtime.lock().session_allow_exes.contains(&norm);
                self.runtime.lock().session_allow_exes.insert(norm.clone());
                let settings = self.store.load_settings()?;
                if let Err(err) = self.reapply_enforcement_locked(&settings) {
                    if !prev_present {
                        self.runtime.lock().session_allow_exes.remove(&norm);
                    }
                    return Err(err);
                }
                self.store.get_family(&p.family_id)?
            }
            AskToConnectDecision::AllowTemporarily { duration_secs } => {
                let clamped = duration_secs.clamp(60, 24 * 3600);
                let expires_at = Utc::now() + ChronoDuration::seconds(clamped as i64);
                let fam = if self.store.get_family(&p.family_id)?.is_some() {
                    self.set_executable_rule_locked(&p.app_id, RuleAction::Allow)
                        .or_else(|_| self.set_family_rule_locked(&p.family_id, RuleAction::Allow))?
                } else {
                    self.upsert_app_rule_locked(&normalize_windows_path(&p.exe_path), RuleAction::Allow)?
                };
                self.runtime.lock().timed_allows.insert(
                    format!("exe:{}", p.app_id),
                    TimedAllowEntry {
                        scope: "executable".to_string(),
                        target_id: p.app_id.clone(),
                        label: p.app_name.clone(),
                        expires_at,
                    },
                );
                Some(fam)
            }
            AskToConnectDecision::Block => {
                if let Some(fam) = self.store.get_family(&p.family_id)? {
                    if fam.executables.iter().any(|e| e.id == p.app_id) {
                        Some(self.set_executable_rule_locked(&p.app_id, RuleAction::Block)?)
                    } else {
                        Some(self.upsert_app_rule_locked(
                            &normalize_windows_path(&p.exe_path),
                            RuleAction::Block,
                        )?)
                    }
                } else {
                    Some(self.upsert_app_rule_locked(
                        &normalize_windows_path(&p.exe_path),
                        RuleAction::Block,
                    )?)
                }
            }
        };

        // Remove only after persistence/enforcement succeeded.
        self.runtime.lock().pending_prompts.remove(prompt_id);

        let app_id = p.app_id.clone();
        let app_name = p.app_name.clone();
        let exe_path = p.exe_path.clone();
        let net_profile_id = p.network_profile_id.clone();

        self.log_entry_and_emit(ActivityLogEntry {
            id: 0,
            timestamp: Utc::now(),
            event_kind: ActivityEventKind::AskToConnectDecision,
            app_id: Some(app_id),
            app_name: Some(app_name.clone()),
            exe_path: Some(exe_path),
            network_profile_id: Some(net_profile_id),
            remote_addr: None,
            remote_port: None,
            protocol: None,
            details: format!("Ask-to-Connect for '{app_name}' -> {decision:?}"),
        });
        Ok(result_family)
    }

    pub fn respond_quota_alert(
        &self,
        _alert_id: &str,
        profile_id: &str,
        decision: QuotaDecision,
    ) -> DomainResult<NetworkProfile> {
        let _guard = self.op_lock.lock();
        let mut profile = self
            .store
            .get_network_profile(profile_id)?
            .ok_or_else(|| DomainError::NotFound(format!("network profile {profile_id}")))?;

        match decision {
            QuotaDecision::Cut => {
                profile.quota_cut_active = true;
                profile.quota_continued_until = None;
            }
            QuotaDecision::Continue => {
                profile.quota_cut_active = false;
                profile.quota_continued_until = Some(Utc::now() + ChronoDuration::hours(24));
            }
        }
        self.store.upsert_network_profile(&profile)?;
        if let Ok(profiles) = self.store.list_network_profiles() {
            self.traffic.update_profiles(profiles);
        }
        let settings = self.store.load_settings()?;
        if let Err(err) = self.reapply_enforcement_locked(&settings) {
            warn!("WFP reapply after respond_quota_alert warning: {err}");
        }

        match decision {
            QuotaDecision::Cut => {
                self.log_and_emit(
                    ActivityEventKind::QuotaCut,
                    None,
                    None,
                    Some(profile.id.clone()),
                    format!("Quota Cut (قطع) activated on '{}'", profile.name),
                );
            }
            QuotaDecision::Continue => {
                self.log_and_emit(
                    ActivityEventKind::QuotaContinue,
                    None,
                    None,
                    Some(profile.id.clone()),
                    format!("Quota Continue (إكمال) granted for 24h on '{}'", profile.name),
                );
            }
        }
        Ok(profile)
    }

    pub fn update_settings(&self, mut next: AppSettings) -> DomainResult<AppSettings> {
        let _guard = self.op_lock.lock();
        let prev = self.store.load_settings()?;
        next.taskbar_widget_metric = normalize_widget_metric(&next.taskbar_widget_metric);

        let prev_mode = prev.firewall_mode;
        let prev_wu = prev.windows_update_block_enabled;
        let mode_changed = prev_mode != next.firewall_mode;
        let warp_changed = prev.warp_dns_guard_enabled != next.warp_dns_guard_enabled;
        if next.taskbar_widget_network_profile_id.trim().is_empty() {
            next.taskbar_widget_network_profile_id = "all".to_string();
        }
        let widget_profile_changed =
            prev.taskbar_widget_network_profile_id != next.taskbar_widget_network_profile_id;

        if next.firewall_mode == FirewallMode::Paused {
            // Paused always wins — never enable Windows Update block only to disable it immediately.
            next.windows_update_block_enabled = false;
            if mode_changed || prev_wu {
                let restored = self.update_blocker.restore_update_services(self.store.as_ref())?;
                {
                    let mut rt = self.runtime.lock();
                    rt.last_update_report = restored;
                    rt.last_scoped_allow_exes.clear();
                }
                self.traffic
                    .sync_enforcement_state(FirewallMode::Paused, HashSet::new(), HashSet::new());
                self.firewall.remove_all_filters()?;
                self.limiter.clear_rules()?;
            }
            self.store.save_settings(&next)?;
            if widget_profile_changed {
                let active_id = self.runtime.lock().last_active_profile_id.clone();
                self.reload_period_totals(
                    &next.taskbar_widget_network_profile_id,
                    active_id.as_deref(),
                    Utc::now(),
                );
            }
            if mode_changed {
                self.log_and_emit(
                    ActivityEventKind::ModeChanged,
                    None,
                    None,
                    None,
                    format!("Firewall mode switched from {prev_mode:?} to {:?}", next.firewall_mode),
                );
            }
            if prev_wu {
                self.log_and_emit(
                    ActivityEventKind::ServiceStateChanged,
                    None,
                    None,
                    None,
                    "Windows Update blocker disabled & services restored from snapshot".into(),
                );
            }
            if mode_changed || prev_wu || warp_changed {
                self.emit(IpcEvent::EngineStatusChanged(self.current_engine_status()));
            }
            self.emit(IpcEvent::SettingsChanged(next.clone()));
            return Ok(next);
        }

        let wu_changed = prev_wu != next.windows_update_block_enabled;
        if wu_changed {
            let report = if next.windows_update_block_enabled {
                self.update_blocker.enable_update_block(self.store.as_ref())?
            } else {
                self.update_blocker.restore_update_services(self.store.as_ref())?
            };
            self.runtime.lock().last_update_report = report;
        }

        self.store.save_settings(&next)?;
        if widget_profile_changed {
            let active_id = self.runtime.lock().last_active_profile_id.clone();
            self.reload_period_totals(
                &next.taskbar_widget_network_profile_id,
                active_id.as_deref(),
                Utc::now(),
            );
        }

        if mode_changed || warp_changed || wu_changed {
            self.reapply_enforcement_locked(&next)?;
        }
        if wu_changed {
            self.log_and_emit(
                if next.windows_update_block_enabled {
                    ActivityEventKind::UpdateBlocked
                } else {
                    ActivityEventKind::ServiceStateChanged
                },
                None,
                None,
                None,
                if next.windows_update_block_enabled {
                    "Windows Update blocker enabled (atomic snapshot stored)".into()
                } else {
                    "Windows Update blocker disabled & services restored from snapshot".into()
                },
            );
        }
        if mode_changed {
            self.log_and_emit(
                ActivityEventKind::ModeChanged,
                None,
                None,
                None,
                format!("Firewall mode switched from {prev_mode:?} to {:?}", next.firewall_mode),
            );
        }
        self.emit(IpcEvent::SettingsChanged(next.clone()));
        Ok(next)
    }

    fn resolve_active_profile(
        active_networks: &[ActiveNetworkInfo],
        profiles: &[NetworkProfile],
    ) -> NetworkProfile {
        let active_primary = pick_primary_adapter(active_networks);
        let persisted_default = profiles
            .iter()
            .find(|p| p.id == DEFAULT_UNKNOWN_NETWORK_PROFILE_ID || p.is_default_unknown_policy)
            .cloned()
            .unwrap_or_else(NetworkProfile::default_unknown_policy);

        active_primary
            .and_then(|n| resolve_profile_for_adapter(n, profiles).cloned())
            .unwrap_or(persisted_default)
    }

    fn accumulate_net_deltas(&self, active_networks: &[ActiveNetworkInfo]) -> (u64, u64) {
        let mut ul_total = 0u64;
        let mut dl_total = 0u64;
        let mut rt = self.runtime.lock();
        for net in active_networks {
            if !net.is_connected || is_virtual_adapter(net) {
                continue;
            }
            let prev = rt
                .last_net_bytes
                .entry(net.adapter_guid.clone())
                .or_insert((net.upload_bytes_session, net.download_bytes_session));
            let ul_d = net.upload_bytes_session.saturating_sub(prev.0);
            let dl_d = net.download_bytes_session.saturating_sub(prev.1);
            *prev = (net.upload_bytes_session, net.download_bytes_session);
            ul_total = ul_total.saturating_add(ul_d);
            dl_total = dl_total.saturating_add(dl_d);
        }
        (ul_total, dl_total)
    }

    fn resolve_widget_profile_filter(
        setting: &str,
        active_profile_id: Option<&str>,
    ) -> Option<String> {
        let trimmed = setting.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("all") {
            None
        } else if trimmed.eq_ignore_ascii_case("auto") {
            active_profile_id.map(str::to_string)
        } else {
            Some(trimmed.to_string())
        }
    }

    fn reload_period_totals(
        &self,
        setting: &str,
        active_profile_id: Option<&str>,
        now: DateTime<Utc>,
    ) {
        let normalized = {
            let t = setting.trim();
            if t.is_empty() {
                "all".to_string()
            } else {
                t.to_string()
            }
        };
        let filter = Self::resolve_widget_profile_filter(&normalized, active_profile_id);
        let today_start_utc = start_of_utc_day(now);
        let month_start_utc = start_of_utc_month(now);
        match self.store.load_profile_period_totals_filtered(
            today_start_utc,
            month_start_utc,
            filter.as_deref(),
        ) {
            Ok((today_dl, today_ul, month_dl, month_ul)) => {
                let mut rt = self.runtime.lock();
                rt.widget_profile_setting = normalized;
                rt.usage_day_key = utc_day_key(now);
                rt.usage_month_key = utc_month_key(now);
                rt.today_download_bytes = today_dl;
                rt.today_upload_bytes = today_ul;
                rt.month_download_bytes = month_dl;
                rt.month_upload_bytes = month_ul;
            }
            Err(err) => {
                warn!("Failed loading persisted period totals for usage seeding: {err}");
                let mut rt = self.runtime.lock();
                rt.widget_profile_setting = normalized;
                rt.usage_day_key = utc_day_key(now);
                rt.usage_month_key = utc_month_key(now);
            }
        }
    }

    fn apply_usage_totals_delta(
        &self,
        total_delta: (u64, u64),
        active_profile_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> (u64, u64, u64, u64, u64, u64) {
        // `total_delta` is `app_delta + unattributed_physical_nic_delta` (already
        // written to `traffic_history`), so the taskbar widget matches AnalyticsPage,
        // UsageCalendarView, AND real ISP/VMware/Hotspot usage 100%.
        let mut rt = self.runtime.lock();
        ensure_usage_period_rollover(&mut rt, now);
        let filter = Self::resolve_widget_profile_filter(
            &rt.widget_profile_setting,
            active_profile_id,
        );
        let matches = match (filter.as_deref(), active_profile_id) {
            (None, _) => true,
            (Some(target), Some(active)) => target == active,
            (Some(_), None) => false,
        };
        if matches {
            let (ul_d, dl_d) = total_delta;
            rt.session_upload_bytes = rt.session_upload_bytes.saturating_add(ul_d);
            rt.session_download_bytes = rt.session_download_bytes.saturating_add(dl_d);
            rt.today_upload_bytes = rt.today_upload_bytes.saturating_add(ul_d);
            rt.today_download_bytes = rt.today_download_bytes.saturating_add(dl_d);
            rt.month_upload_bytes = rt.month_upload_bytes.saturating_add(ul_d);
            rt.month_download_bytes = rt.month_download_bytes.saturating_add(dl_d);
        }
        (
            rt.session_download_bytes,
            rt.session_upload_bytes,
            rt.today_download_bytes,
            rt.today_upload_bytes,
            rt.month_download_bytes,
            rt.month_upload_bytes,
        )
    }

    /// Flushes any accumulated per-app and per-network usage deltas into SQLite prior to exit.
    pub fn flush_usage_on_shutdown(&self) {
        let now = Utc::now();
        let traffic_snap = self.build_traffic_snapshot();
        let Ok(profiles) = self.store.list_network_profiles() else {
            return;
        };
        let active_profile =
            Self::resolve_active_profile(&traffic_snap.active_networks, &profiles);

        let net_delta = self.accumulate_net_deltas(&traffic_snap.active_networks);
        let net_delta_total = net_delta.0.saturating_add(net_delta.1);
        if net_delta_total > 0 {
            let _ = self
                .store
                .record_network_bytes(&active_profile.id, net_delta_total, now);
        }
        let app_delta = self.record_app_history_deltas(&traffic_snap.apps, &active_profile.id, now);
        let total_delta = self.record_unattributed_history_delta(
            net_delta,
            app_delta,
            &active_profile.id,
            now,
        );
        let _ = self.apply_usage_totals_delta(
            total_delta,
            Some(&active_profile.id),
            now,
        );
        info!("Flushed final traffic usage deltas to SQLite for shutdown");
    }

    /// Periodic 1-second tick called by the service runtime loop:
    /// broadcasts live traffic, tracks quota usage, switches network profiles, detects newly installed apps,
    /// and flushes SQLite history buckets.
    pub fn process_tick(&self, outbound_attempts: Vec<OutboundAttemptEvent>) {
        let now = Utc::now();
        let mut traffic_snap = self.build_traffic_snapshot();

        let profiles = match self.store.list_network_profiles() {
            Ok(p) => p,
            Err(_) => {
                self.emit(IpcEvent::TrafficTick(traffic_snap));
                return;
            }
        };
        let active_primary = pick_primary_adapter(&traffic_snap.active_networks);
        let active_profile =
            Self::resolve_active_profile(&traffic_snap.active_networks, &profiles);

        // 1. Detect active network switch & apply per-profile policies
        let (switched, is_first_observation, tick) = {
            let mut rt = self.runtime.lock();
            rt.tick_counter = rt.tick_counter.saturating_add(1);
            prune_pending_prompts(&mut rt.pending_prompts, now);
            let prev_id = rt.last_active_profile_id.clone();
            let sw = if prev_id.as_deref() != Some(active_profile.id.as_str()) {
                rt.last_active_profile_id = Some(active_profile.id.clone());
                true
            } else {
                false
            };
            (sw, prev_id.is_none(), rt.tick_counter)
        };

        // 2. Accumulate interface bytes, update TrafficSnapshot totals, & check Data Quota thresholds
        let net_delta = self.accumulate_net_deltas(&traffic_snap.active_networks);
        let net_delta_total = net_delta.0.saturating_add(net_delta.1);
        if switched {
            let setting = self.runtime.lock().widget_profile_setting.clone();
            if setting.eq_ignore_ascii_case("auto") {
                self.reload_period_totals(&setting, Some(&active_profile.id), now);
            }
        }
        let app_delta = self.record_app_history_deltas(&traffic_snap.apps, &active_profile.id, now);
        let total_delta = self.record_unattributed_history_delta(
            net_delta,
            app_delta,
            &active_profile.id,
            now,
        );
        let (s_dl, s_ul, t_dl, t_ul, m_dl, m_ul) =
            self.apply_usage_totals_delta(total_delta, Some(&active_profile.id), now);
        traffic_snap.total_session_download_bytes = s_dl;
        traffic_snap.total_session_upload_bytes = s_ul;
        traffic_snap.total_today_download_bytes = t_dl;
        traffic_snap.total_today_upload_bytes = t_ul;
        traffic_snap.total_month_download_bytes = m_dl;
        traffic_snap.total_month_upload_bytes = m_ul;
        self.emit(IpcEvent::TrafficTick(traffic_snap.clone()));

        if switched {
            // Sync enforcement before NetworkChanged so SettingsChanged & EngineStatusChanged
            // reach IPC subscribers (Tauri tray / UI) in causal order with profile switch.
            {
                let _guard = self.op_lock.lock();
                self.sync_active_profile_enforcement_locked(&active_profile, is_first_observation);
            }
            self.emit(IpcEvent::NetworkChanged {
                active_networks: traffic_snap.active_networks.clone(),
                applied_profile: active_profile.clone(),
            });
        }

        if net_delta_total > 0 {
            if let Ok(Some(updated_profile)) =
                self.store
                    .record_network_bytes(&active_profile.id, net_delta_total, now)
            {
                if updated_profile.should_trigger_quota(now) {
                    self.handle_quota_breach(&updated_profile, now);
                }
            }
        }

        // 3. Every 4 ticks, discover newly launched executables and refresh live ScopedRuntime permits
        if tick % 4 == 0 {
            let discovered_new = match self.discover_new_running_apps() {
                Ok(changed) => changed,
                Err(err) => {
                    warn!("Live process auto-discovery warning: {err}");
                    false
                }
            };
            if !discovered_new {
                if let Ok(mut families) = self.store.list_families() {
                    if !families.is_empty() {
                        let procs = snapshot_running_processes();
                        let current_scoped =
                            compute_scoped_runtimes_for_families(&mut families, &procs);
                        let current_running = Self::collect_running_app_ids(&families);
                        let (scoped_changed, running_changed) = {
                            let mut rt = self.runtime.lock();
                            let sc = rt.last_scoped_allow_exes != current_scoped;
                            let rc = rt.last_running_app_ids != current_running;
                            if rc {
                                rt.last_running_app_ids = current_running;
                            }
                            (sc, rc)
                        };
                        if scoped_changed {
                            if let Ok(settings) = self.store.load_settings() {
                                let _guard = self.op_lock.lock();
                                if let Err(err) = self.reapply_enforcement_locked(&settings) {
                                    warn!("WFP reapply on scoped runtime change warning: {err}");
                                }
                            }
                            self.emit_app_tree_updated(families);
                        } else if running_changed {
                            self.emit_app_tree_updated(families);
                        }
                    }
                }
            }
        }

        // 4. Every ~20 ticks, check for newly installed applications (Registry/Start Menu/WindowsApps)
        if tick % NEW_INSTALL_CHECK_INTERVAL_TICKS == 0 {
            if let Ok(settings) = self.store.load_settings() {
                if settings.notify_on_new_app_install
                    && settings.firewall_mode != FirewallMode::Paused
                    && !self.live_scan_in_flight.load(Ordering::Acquire)
                {
                    if let Err(err) =
                        self.discover_newly_installed_apps(active_primary, &active_profile, now)
                    {
                        warn!("Fast new-install discovery warning: {err}");
                    }
                }
            }
        }

        // 5. Record blocked outbound attempts into the deduplicated Dropped-Packets Inspector
        if !outbound_attempts.is_empty() {
            for att in &outbound_attempts {
                let app_name = Path::new(&att.exe_path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(&att.exe_path)
                    .to_string();
                self.dropped_packets.record(
                    att.exe_path.clone(),
                    app_name,
                    att.remote_addr.clone(),
                    att.remote_port,
                    att.protocol.clone(),
                    "outbound".to_string(),
                    0,
                    Some("WFP Outbound Rule".to_string()),
                );
            }
        }

        // 6. Expire timed allow rules automatically
        self.expire_timed_allows(now);

        // 7. Emit Ask-to-Connect prompts for unruled outbound attempts when enabled on active profile
        if active_profile.ask_to_connect_enabled && !outbound_attempts.is_empty() {
            self.handle_outbound_attempts(outbound_attempts, active_primary, &active_profile, now);
        }
    }

    fn handle_quota_breach(&self, profile: &NetworkProfile, now: DateTime<Utc>) {
        let _guard = self.op_lock.lock();
        let alert = QuotaAlertPayload {
            alert_id: Uuid::new_v4().to_string(),
            timestamp: now,
            profile_id: profile.id.clone(),
            profile_name: profile.name.clone(),
            period: profile.quota_period,
            action: profile.quota_action,
            bytes_used: profile.active_period_used_bytes(),
            quota_limit_bytes: profile.quota_limit_bytes,
        };
        match profile.quota_action {
            netlock_domain::QuotaAction::AutoCut => {
                let mut p = profile.clone();
                p.quota_cut_active = true;
                if let Err(err) = self.store.upsert_network_profile(&p) {
                    warn!("Failed persisting quota Auto-Cut for '{}': {err}", p.name);
                    return;
                }
                if let Ok(profiles) = self.store.list_network_profiles() {
                    self.traffic.update_profiles(profiles);
                }
                if let Ok(settings) = self.store.load_settings() {
                    if let Err(err) = self.reapply_enforcement_locked(&settings) {
                        warn!("WFP reapply after quota Auto-Cut warning: {err}");
                    }
                }
                self.log_and_emit(
                    ActivityEventKind::QuotaCut,
                    None,
                    None,
                    Some(p.id.clone()),
                    format!(
                        "Auto-Cut triggered on '{}' ({} bytes used)",
                        p.name, alert.bytes_used
                    ),
                );
                self.emit(IpcEvent::QuotaAutoCutApplied(alert));
            }
            netlock_domain::QuotaAction::AskCutContinue => {
                // Snooze temporarily for 2 minutes while waiting for Cut/Continue response so UI doesn't get spammed every 1s
                let mut p = profile.clone();
                p.quota_continued_until = Some(now + ChronoDuration::minutes(2));
                if let Err(err) = self.store.upsert_network_profile(&p) {
                    warn!("Failed persisting quota snooze for '{}': {err}", p.name);
                    return;
                }
                if let Ok(profiles) = self.store.list_network_profiles() {
                    self.traffic.update_profiles(profiles);
                }
                self.log_and_emit(
                    ActivityEventKind::QuotaWarning,
                    None,
                    None,
                    Some(p.id.clone()),
                    format!("Quota threshold reached on '{}'", p.name),
                );
                self.emit(IpcEvent::QuotaThresholdReached(alert));
            }
        }
    }

    /// Records any physical NIC bytes not attributed by ETW (e.g., VMware Bridged/NAT,
    /// Hyper-V, WSL2, Mobile Hotspot/ICS, `PID 4` kernel downloads, or burst drops) into
    /// `traffic_history` under `SYSTEM_UNATTRIBUTED_APP_ID`, returning the unified
    /// `(upload, download)` delta so totals match both `traffic_history` and real ISP usage.
    fn record_unattributed_history_delta(
        &self,
        net_delta: (u64, u64),
        app_delta: (u64, u64),
        profile_id: &str,
        now: DateTime<Utc>,
    ) -> (u64, u64) {
        let unattr_ul = net_delta.0.saturating_sub(app_delta.0);
        let unattr_dl = net_delta.1.saturating_sub(app_delta.1);
        if unattr_ul > 0 || unattr_dl > 0 {
            let aligned_minute = (now.minute() / 5) * 5;
            let minute_bucket = now
                .with_minute(aligned_minute)
                .and_then(|d| d.with_second(0))
                .and_then(|d| d.with_nanosecond(0))
                .unwrap_or(now);
            let hour_bucket = now
                .with_minute(0)
                .and_then(|d| d.with_second(0))
                .and_then(|d| d.with_nanosecond(0))
                .unwrap_or(now);
            let day_bucket = hour_bucket.with_hour(0).unwrap_or(hour_bucket);

            for (bucket_start, granularity) in [
                (minute_bucket, HistoryGranularity::Minute),
                (hour_bucket, HistoryGranularity::Hourly),
                (day_bucket, HistoryGranularity::Daily),
            ] {
                let _ = self.store.record_traffic_bucket(&TrafficHistoryBucket {
                    bucket_start,
                    granularity,
                    app_id: Some(SYSTEM_UNATTRIBUTED_APP_ID.to_string()),
                    network_profile_id: Some(profile_id.to_string()),
                    upload_bytes: unattr_ul,
                    download_bytes: unattr_dl,
                });
            }
        }
        (
            app_delta.0.saturating_add(unattr_ul),
            app_delta.1.saturating_add(unattr_dl),
        )
    }

    fn record_app_history_deltas(
        &self,
        apps: &[AppTrafficStats],
        profile_id: &str,
        now: DateTime<Utc>,
    ) -> (u64, u64) {
        let aligned_minute = (now.minute() / 5) * 5;
        let minute_bucket = now
            .with_minute(aligned_minute)
            .and_then(|d| d.with_second(0))
            .and_then(|d| d.with_nanosecond(0))
            .unwrap_or(now);
        let hour_bucket = now
            .with_minute(0)
            .and_then(|d| d.with_second(0))
            .and_then(|d| d.with_nanosecond(0))
            .unwrap_or(now);
        let day_bucket = hour_bucket.with_hour(0).unwrap_or(hour_bucket);

        let mut deltas = Vec::new();
        let mut active_net_apps = Vec::new();
        let mut total_ul = 0u64;
        let mut total_dl = 0u64;
        let should_prune_hourly = {
            let mut rt = self.runtime.lock();
            for app in apps {
                let prev = rt
                    .last_app_bytes
                    .entry(app.app_id.clone())
                    .or_insert((0, 0));
                let ul = app.upload_bytes_total.saturating_sub(prev.0);
                let dl = app.download_bytes_total.saturating_sub(prev.1);
                *prev = (app.upload_bytes_total, app.download_bytes_total);
                if ul > 0 || dl > 0 {
                    total_ul = total_ul.saturating_add(ul);
                    total_dl = total_dl.saturating_add(dl);
                    deltas.push((app.app_id.clone(), ul, dl));
                }
                if ul > 0 || dl > 0 || app.active_connections > 0 || app.blocked_attempt_bytes > 0 {
                    active_net_apps.push(app.app_id.clone());
                }
            }
            if now.signed_duration_since(rt.last_minute_prune) >= ChronoDuration::hours(1) {
                rt.last_minute_prune = now;
                true
            } else {
                false
            }
        };
        self.promote_runtime_network_capable(&active_net_apps);

        for (app_id, ul, dl) in deltas {
            let _ = self.store.record_traffic_bucket(&TrafficHistoryBucket {
                bucket_start: minute_bucket,
                granularity: HistoryGranularity::Minute,
                app_id: Some(app_id.clone()),
                network_profile_id: Some(profile_id.to_string()),
                upload_bytes: ul,
                download_bytes: dl,
            });
            let _ = self.store.record_traffic_bucket(&TrafficHistoryBucket {
                bucket_start: hour_bucket,
                granularity: HistoryGranularity::Hourly,
                app_id: Some(app_id.clone()),
                network_profile_id: Some(profile_id.to_string()),
                upload_bytes: ul,
                download_bytes: dl,
            });
            let _ = self.store.record_traffic_bucket(&TrafficHistoryBucket {
                bucket_start: day_bucket,
                granularity: HistoryGranularity::Daily,
                app_id: Some(app_id),
                network_profile_id: Some(profile_id.to_string()),
                upload_bytes: ul,
                download_bytes: dl,
            });
        }

        if should_prune_hourly {
            let _ = self
                .store
                .prune_traffic_history(HistoryGranularity::Minute, now - ChronoDuration::days(7));
            let _ = self.store.prune_activity_logs(ACTIVITY_LOG_KEEP_LATEST);
        }

        (total_ul, total_dl)
    }

    fn handle_outbound_attempts(
        &self,
        attempts: Vec<OutboundAttemptEvent>,
        active_net: Option<&ActiveNetworkInfo>,
        active_profile: &NetworkProfile,
        now: DateTime<Utc>,
    ) {
        let Ok(settings) = self.store.load_settings() else {
            return;
        };
        if settings.firewall_mode == FirewallMode::Paused {
            return;
        }
        let Ok(families) = self.store.list_families() else {
            return;
        };

        for attempt in attempts {
            let norm = normalize_windows_path(&attempt.exe_path);
            let app_id = stable_app_id(&norm);
            self.promote_runtime_network_capable(std::slice::from_ref(&app_id));

            // Skip if already session-permitted or already explicitly allowed
            let already_allowed = {
                let rt = self.runtime.lock();
                if rt.session_allow_exes.contains(&norm) {
                    true
                } else {
                    families.iter().any(|fam| {
                        fam.executables.iter().any(|e| {
                            e.id == app_id
                                && (e.is_system_critical
                                    || fam.effective_action_for(&e.id) == RuleAction::Allow)
                        })
                    })
                }
            };
            if already_allowed {
                continue;
            }

            let fam_opt = families
                .iter()
                .find(|f| f.executables.iter().any(|e| e.id == app_id));
            let exe_opt = fam_opt.and_then(|f| f.executables.iter().find(|e| e.id == app_id));

            let prompt_id = Uuid::new_v4().to_string();
            let app_name = Path::new(&norm)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| norm.clone());
            let install_dir = exe_opt
                .map(|e| e.install_dir.clone())
                .unwrap_or_else(|| parent_folder(&norm));

            let prompt = AskToConnectPrompt {
                prompt_id: prompt_id.clone(),
                timestamp: now,
                app_id: app_id.clone(),
                family_id: fam_opt
                    .map(|f| f.id.clone())
                    .unwrap_or_else(|| stable_family_id(None, &parent_folder(&norm))),
                app_name: app_name.clone(),
                exe_path: norm.clone(),
                publisher: fam_opt.and_then(|f| f.publisher.clone()),
                icon_base64: fam_opt.and_then(|f| f.icon_base64.clone()),
                remote_addr: attempt.remote_addr.clone(),
                remote_port: attempt.remote_port,
                protocol: attempt.protocol.clone(),
                network_profile_id: active_profile.id.clone(),
                network_name: active_net
                    .map(|n| n.ssid.clone().unwrap_or_else(|| n.friendly_name.clone()))
                    .unwrap_or_else(|| active_profile.name.clone()),
                family_member_count: fam_opt.map(|f| f.executables.len()).unwrap_or(1),
                install_dir: Some(install_dir),
                reason: "outbound_attempt".to_string(),
                is_new_install: false,
                network_capable: true,
            };

            {
                let mut rt = self.runtime.lock();
                prune_pending_prompts(&mut rt.pending_prompts, now);
                if rt
                    .pending_prompts
                    .values()
                    .any(|p| p.prompt.app_id == app_id && !p.prompt.is_new_install)
                {
                    continue;
                }
                rt.pending_prompts.insert(
                    prompt_id,
                    PendingAskPrompt {
                        prompt: prompt.clone(),
                        created_at: now,
                    },
                );
            }

            self.log_and_emit(
                ActivityEventKind::AskToConnectPrompt,
                Some(app_id),
                Some(app_name),
                Some(active_profile.id.clone()),
                format!(
                    "Ask-to-Connect: {}:{} ({})",
                    attempt.remote_addr, attempt.remote_port, attempt.protocol
                ),
            );
            self.emit(IpcEvent::AskToConnect(prompt));
        }
    }

    fn reapply_enforcement_locked(&self, settings: &AppSettings) -> DomainResult<usize> {
        let mut families = self.store.list_families()?;
        let profiles = self.store.list_network_profiles()?;
        let active_nets = self.traffic.snapshot_networks();
        let active_profile = pick_primary_adapter(&active_nets)
            .and_then(|n| resolve_profile_for_adapter(n, &profiles));

        let quota_cut_active = active_profile.map(|p| p.quota_cut_active).unwrap_or(false)
            || profiles.iter().any(|p| {
                p.id == DEFAULT_UNKNOWN_NETWORK_PROFILE_ID
                    && p.quota_cut_active
                    && active_profile.is_none()
            });

        let session_allows: Vec<String> = self
            .runtime
            .lock()
            .session_allow_exes
            .iter()
            .cloned()
            .collect();

        if settings.firewall_mode == FirewallMode::Paused {
            self.runtime.lock().last_scoped_allow_exes.clear();
            self.traffic
                .sync_enforcement_state(FirewallMode::Paused, HashSet::new(), HashSet::new());
            self.firewall.remove_all_filters()?;
            self.limiter.clear_rules()?;
            self.emit(IpcEvent::EngineStatusChanged(self.current_engine_status()));
            return Ok(0);
        }

        if let Ok(custom_rules) = self.store.list_custom_rules() {
            self.firewall.set_custom_rules(custom_rules);
        }
        self.firewall.set_telemetry_blocklist(
            settings.telemetry_blocklist_enabled,
            settings.telemetry_categories.clone(),
        );

        let procs = if families.is_empty() {
            Vec::new()
        } else {
            snapshot_running_processes()
        };
        let scoped_allows = compute_scoped_runtimes_for_families(&mut families, &procs);

        let mut blocked_app_ids = HashSet::new();
        for fam in &families {
            for exe in &fam.executables {
                if quota_cut_active || fam.effective_action_for(&exe.id) == RuleAction::Block {
                    blocked_app_ids.insert(exe.id.clone());
                }
            }
        }
        let mut active_etw_exempt: HashSet<String> = if quota_cut_active {
            HashSet::new()
        } else {
            scoped_allows.iter().cloned().collect()
        };
        if !quota_cut_active {
            for s in &session_allows {
                active_etw_exempt.insert(normalize_windows_path(s));
            }
        }

        self.runtime.lock().last_scoped_allow_exes = scoped_allows.clone();
        self.traffic
            .sync_enforcement_state(settings.firewall_mode, blocked_app_ids, active_etw_exempt);

        if let Err(err) = self.limiter.update_rules(&families) {
            warn!("Speed limiter update warning: {err}");
        }

        match self.firewall.apply_policy(
            settings.firewall_mode,
            settings.warp_dns_guard_enabled,
            settings.windows_update_block_enabled,
            quota_cut_active,
            &families,
            &session_allows,
            &scoped_allows,
        ) {
            Ok(count) => {
                info!(
                    "WFP policy applied: {} filters (mode={:?})",
                    count, settings.firewall_mode
                );
                self.emit(IpcEvent::EngineStatusChanged(self.current_engine_status()));
                Ok(count)
            }
            Err(err) => {
                warn!("WFP policy enforcement failed: {err}");
                self.emit(IpcEvent::EngineStatusChanged(self.current_engine_status()));
                Err(err)
            }
        }
    }

    fn log_and_emit(
        &self,
        kind: ActivityEventKind,
        app_id: Option<String>,
        app_name: Option<String>,
        network_profile_id: Option<String>,
        details: String,
    ) {
        self.log_entry_and_emit(ActivityLogEntry {
            id: 0,
            timestamp: Utc::now(),
            event_kind: kind,
            app_id,
            app_name,
            exe_path: None,
            network_profile_id,
            remote_addr: None,
            remote_port: None,
            protocol: None,
            details,
        });
    }

    fn log_entry_and_emit(&self, entry: ActivityLogEntry) {
        if let Ok(id) = self.store.append_activity(&entry) {
            let mut emitted = entry;
            emitted.id = id;
            self.emit(IpcEvent::ActivityLogged(emitted));
        }
    }

    fn set_temporary_allow(
        &self,
        target: SpeedLimitTarget,
        duration_secs: u64,
    ) -> DomainResult<AppFamily> {
        let clamped = duration_secs.clamp(60, 24 * 3600);
        let expires_at = Utc::now() + ChronoDuration::seconds(clamped as i64);
        let _guard = self.op_lock.lock();
        let (key, scope, target_id, fam) = match target {
            SpeedLimitTarget::Family(ref id) => {
                let f = self.set_family_rule_locked(id, RuleAction::Allow)?;
                (format!("fam:{id}"), "family".to_string(), id.clone(), f)
            }
            SpeedLimitTarget::Executable(ref id) => {
                let f = self.set_executable_rule_locked(id, RuleAction::Allow)?;
                (format!("exe:{id}"), "executable".to_string(), id.clone(), f)
            }
        };
        let label = if scope == "family" {
            fam.name.clone()
        } else {
            fam.executables
                .iter()
                .find(|e| e.id == target_id)
                .map(|e| e.name.clone())
                .unwrap_or_else(|| fam.name.clone())
        };
        self.runtime.lock().timed_allows.insert(
            key,
            TimedAllowEntry {
                scope,
                target_id,
                label,
                expires_at,
            },
        );
        Ok(fam)
    }

    fn clear_temporary_allow(&self, target: SpeedLimitTarget) -> DomainResult<()> {
        let key = match target {
            SpeedLimitTarget::Family(id) => format!("fam:{id}"),
            SpeedLimitTarget::Executable(id) => format!("exe:{id}"),
        };
        self.runtime.lock().timed_allows.remove(&key);
        Ok(())
    }

    fn expire_timed_allows(&self, now: DateTime<Utc>) {
        let expired: Vec<TimedAllowEntry> = {
            let mut rt = self.runtime.lock();
            let mut out = Vec::new();
            rt.timed_allows.retain(|_, entry| {
                if entry.expires_at <= now {
                    out.push(entry.clone());
                    false
                } else {
                    true
                }
            });
            out
        };
        if expired.is_empty() {
            return;
        }
        let _guard = self.op_lock.lock();
        let mut changed = false;
        for entry in expired {
            let res = if entry.scope == "family" {
                self.set_family_rule_locked(&entry.target_id, RuleAction::Block)
            } else {
                self.set_executable_rule_locked(&entry.target_id, RuleAction::Block)
            };
            if res.is_ok() {
                changed = true;
                self.log_and_emit(
                    ActivityEventKind::TimedAllowExpired,
                    Some(entry.target_id),
                    Some(entry.label.clone()),
                    None,
                    format!("Temporary allow expired for '{}' — reverted to Block", entry.label),
                );
            }
        }
        if changed {
            if let Ok(families) = self.store.list_families() {
                self.emit_app_tree_updated(families);
            }
        }
    }

    fn upsert_custom_rule(&self, mut rule: CustomRule) -> DomainResult<CustomRule> {
        let _guard = self.op_lock.lock();
        if rule.id.trim().is_empty() {
            rule.id = format!("cr_{}", &Uuid::new_v4().simple().to_string()[..12]);
        }
        let saved = self.store.upsert_custom_rule(&rule)?;
        if let Ok(settings) = self.store.load_settings() {
            let _ = self.reapply_enforcement_locked(&settings);
        }
        Ok(saved)
    }

    fn delete_custom_rule(&self, rule_id: &str) -> DomainResult<()> {
        let _guard = self.op_lock.lock();
        self.store.delete_custom_rule(rule_id)?;
        if let Ok(settings) = self.store.load_settings() {
            let _ = self.reapply_enforcement_locked(&settings);
        }
        Ok(())
    }

    fn export_config_json(&self) -> DomainResult<String> {
        let settings = self.store.load_settings()?;
        let profiles = self.store.list_network_profiles()?;
        let custom_rules = self.store.list_custom_rules()?;
        let auto_rules = self.store.list_auto_rules()?;
        let families = self.store.list_families()?;
        let mut app_rules = Vec::new();
        for fam in families {
            for exe in fam.executables {
                if exe.action != RuleAction::Inherit || exe.speed_limit.is_active() {
                    app_rules.push(serde_json::json!({
                        "exe_path": exe.exe_path,
                        "action": exe.action,
                        "speed_limit": exe.speed_limit,
                    }));
                }
            }
        }
        let bundle = serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "exported_at": Utc::now().to_rfc3339(),
            "settings": settings,
            "network_profiles": profiles,
            "custom_rules": custom_rules,
            "auto_rules": auto_rules,
            "app_rules": app_rules,
        });
        serde_json::to_string_pretty(&bundle)
            .map_err(|e| DomainError::Repository(format!("serialize backup: {e}")))
    }

    fn import_config_json(
        &self,
        bundle_json: &str,
        dry_run: bool,
    ) -> DomainResult<ConfigImportReport> {
        let val: serde_json::Value = serde_json::from_str(bundle_json)
            .map_err(|e| DomainError::Validation(format!("Invalid JSON backup: {e}")))?;
        let settings: Option<AppSettings> = val
            .get("settings")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok());
        let profiles: Vec<NetworkProfile> = val
            .get("network_profiles")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let custom_rules: Vec<CustomRule> = val
            .get("custom_rules")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let auto_rules: Vec<PublisherAutoRule> = val
            .get("auto_rules")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let app_rules = val
            .get("app_rules")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        let report = ConfigImportReport {
            dry_run,
            rules_added_or_updated: app_rules.len(),
            profiles_added_or_updated: profiles.len(),
            custom_rules_count: custom_rules.len(),
            auto_rules_count: auto_rules.len(),
            settings_updated: settings.is_some(),
            summary: format!(
                "{} app rules, {} profiles, {} custom rules, {} auto rules",
                app_rules.len(),
                profiles.len(),
                custom_rules.len(),
                auto_rules.len()
            ),
        };

        if dry_run {
            return Ok(report);
        }

        let _guard = self.op_lock.lock();
        if let Some(s) = settings {
            self.store.save_settings(&s)?;
            self.emit(IpcEvent::SettingsChanged(s));
        }
        for p in profiles {
            let _ = self.store.upsert_network_profile(&p);
        }
        for r in custom_rules {
            let _ = self.store.upsert_custom_rule(&r);
        }
        for r in auto_rules {
            let _ = self.store.upsert_auto_rule(&r);
        }
        if let Ok(settings_now) = self.store.load_settings() {
            let _ = self.reapply_enforcement_locked(&settings_now);
        }
        Ok(report)
    }

    fn emit(&self, event: IpcEvent) {
        let _ = self.event_tx.send(event);
    }
}

fn map_err(err: DomainError) -> IpcError {
    let code = match &err {
        DomainError::InvalidPath(_) => "invalid_path",
        DomainError::NotFound(_) => "not_found",
        DomainError::Validation(_) => "validation_error",
        DomainError::ImmutableGuardrail(_) => "immutable_guardrail",
        DomainError::Repository(_) => "repository_error",
        DomainError::Engine(_) => "engine_error",
    };
    IpcError::new(code, err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_prompt(id: &str, app_id: &str, ts: DateTime<Utc>) -> AskToConnectPrompt {
        AskToConnectPrompt {
            prompt_id: id.to_string(),
            timestamp: ts,
            app_id: app_id.to_string(),
            family_id: "fam_test".to_string(),
            app_name: "demo.exe".to_string(),
            exe_path: r"c:\tools\demo.exe".to_string(),
            publisher: None,
            icon_base64: None,
            remote_addr: "1.1.1.1".to_string(),
            remote_port: 443,
            protocol: "TCP".to_string(),
            network_profile_id: DEFAULT_UNKNOWN_NETWORK_PROFILE_ID.to_string(),
            network_name: "Default".to_string(),
            family_member_count: 1,
            install_dir: Some(r"c:\tools".to_string()),
            reason: "outbound_attempt".to_string(),
            is_new_install: false,
            network_capable: true,
        }
    }

    #[test]
    fn prune_pending_prompts_enforces_ttl_and_max_cap() {
        let now = Utc::now();
        let mut map = HashMap::new();
        map.insert(
            "expired".to_string(),
            PendingAskPrompt {
                prompt: dummy_prompt("expired", "app_old", now - ChronoDuration::minutes(11)),
                created_at: now - ChronoDuration::minutes(11),
            },
        );
        for i in 0..(ASK_PROMPT_MAX_PENDING + 5) {
            let ts = now - ChronoDuration::seconds((ASK_PROMPT_MAX_PENDING + 10 - i) as i64);
            let id = format!("p-{i}");
            map.insert(
                id.clone(),
                PendingAskPrompt {
                    prompt: dummy_prompt(&id, &format!("app_{i}"), ts),
                    created_at: ts,
                },
            );
        }

        prune_pending_prompts(&mut map, now);
        assert!(!map.contains_key("expired"));
        assert_eq!(map.len(), ASK_PROMPT_MAX_PENDING);
        // Oldest 5 fresh entries (p-0..p-4) should have been evicted
        assert!(!map.contains_key("p-0"));
        assert!(!map.contains_key("p-4"));
        assert!(map.contains_key("p-5"));
        assert!(map.contains_key(&format!("p-{}", ASK_PROMPT_MAX_PENDING + 4)));
    }
}
