mod controller;
mod logging;
mod pipe_server;
mod scm;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use netlock_data::SqliteStore;
use netlock_domain::{FirewallEngine, TrafficRepository, UpdateBlocker};
use netlock_engine::{
    SystemTrafficMonitor, WfpFirewallEngine, WinDivertSpeedLimiter, WindowsAppDiscovery,
    WindowsUpdateBlocker,
};
use netlock_ipc::PIPE_NAME;
use tokio::sync::watch;
use tracing::{info, warn};

use crate::controller::NetLockCoordinator;
use crate::scm::DispatchOutcome;

fn resolve_data_dir(custom_db: Option<&PathBuf>) -> PathBuf {
    if let Some(p) = custom_db {
        return p
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
    }
    if netlock_engine::is_process_elevated() {
        if let Ok(pd) = std::env::var("ProgramData") {
            return PathBuf::from(pd).join("NetLock");
        }
    }
    if let Ok(local) = std::env::var("LocalAppData") {
        return PathBuf::from(local).join("NetLock");
    }
    PathBuf::from(".netlock-data")
}

fn run_engine_runtime(db_path: PathBuf, shutdown_rx: watch::Receiver<bool>) -> Result<()> {
    let store = Arc::new(SqliteStore::open_file(&db_path).map_err(|e| anyhow::anyhow!("{e}"))?);
    let profiles = store
        .list_network_profiles()
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    let firewall = Arc::new(WfpFirewallEngine::new());
    let (traffic, attempt_rx) = SystemTrafficMonitor::new(profiles);
    let traffic = Arc::new(traffic);
    let limiter = Arc::new(WinDivertSpeedLimiter::new());
    let discovery = Arc::new(WindowsAppDiscovery::new());
    let update_blocker = Arc::new(WindowsUpdateBlocker::new());
    let scm_status = scm::query_service_status();

    let coordinator = Arc::new(NetLockCoordinator::new(
        store,
        firewall.clone(),
        traffic,
        limiter,
        discovery,
        update_blocker,
        scm_status.installed,
    ));

    if let Err(err) = coordinator.bootstrap() {
        warn!("Bootstrap warning: {err}");
    }

    // Background initial app scan so dashboard populates immediately
    let scan_coord = Arc::clone(&coordinator);
    std::thread::spawn(move || {
        if let Err(err) = scan_coord.scan_and_merge_apps(true) {
            warn!("Initial app scan failed: {err}");
        }
    });

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("netlock-service")
        .build()
        .context("build tokio runtime")?;

    let rt_coord = Arc::clone(&coordinator);
    rt.block_on(async move {
        let tick_coord = Arc::clone(&rt_coord);
        let mut tick_shutdown = shutdown_rx.clone();
        let tick_handle = tokio::spawn(async move {
            loop {
                if *tick_shutdown.borrow() {
                    break;
                }
                match tokio::time::timeout(Duration::from_secs(1), tick_shutdown.changed()).await {
                    Ok(Err(_)) => break,
                    Ok(Ok(())) if *tick_shutdown.borrow() => break,
                    Ok(Ok(())) | Err(_) => {
                        if *tick_shutdown.borrow() {
                            break;
                        }
                        let mut attempts = Vec::new();
                        while let Ok(ev) = attempt_rx.try_recv() {
                            attempts.push(ev);
                        }
                        let c = Arc::clone(&tick_coord);
                        let _ = tokio::task::spawn_blocking(move || c.process_tick(attempts)).await;
                    }
                }
            }
        });

        if let Err(err) = pipe_server::run_pipe_server(PIPE_NAME.to_string(), rt_coord, shutdown_rx).await {
            warn!("Pipe server stopped with error: {err}");
        }
        let _ = tick_handle.await;
    });

    // Flush final traffic usage deltas before releasing WFP rules and exiting
    coordinator.flush_usage_on_shutdown();

    // Cleanly drop dynamic WFP filters on controlled shutdown
    let _ = firewall.remove_all_filters();
    info!("NetLock service runtime stopped cleanly");
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let has_flag = |f: &str| args.iter().any(|a| a == f);
    let custom_db = args
        .windows(2)
        .find(|w| w[0] == "--db")
        .map(|w| PathBuf::from(&w[1]));

    if has_flag("--status") {
        let st = scm::query_service_status();
        println!("{}", serde_json::to_string_pretty(&st)?);
        return Ok(());
    }
    if has_flag("--install") {
        let start_now = has_flag("--start");
        scm::install_service(start_now)?;
        println!("Installed {} (auto-start on boot)", scm::SERVICE_NAME);
        return Ok(());
    }
    if has_flag("--uninstall") {
        let data_dir = resolve_data_dir(custom_db.as_ref());
        let db_path = custom_db.unwrap_or_else(|| data_dir.join("netlock.db"));
        if db_path.exists() {
            if let Ok(store) = SqliteStore::open_file(&db_path) {
                let _ = WindowsUpdateBlocker::new().restore_update_services(&store);
            }
        } else if let Ok(store) = SqliteStore::open_in_memory() {
            let _ = WindowsUpdateBlocker::new().restore_update_services(&store);
        }
        scm::uninstall_service()?;
        println!("Uninstalled {}", scm::SERVICE_NAME);
        return Ok(());
    }

    let data_dir = resolve_data_dir(custom_db.as_ref());
    let db_path = custom_db.unwrap_or_else(|| data_dir.join("netlock.db"));
    let log_path = data_dir.join("logs").join("service.log");
    let console_mode = has_flag("--console");

    logging::init_logging(Some(&log_path), console_mode);
    info!("Starting NetLock Service (db={})", db_path.display());

    if !console_mode {
        let svc_db = db_path.clone();
        match scm::try_run_as_service(move |rx| run_engine_runtime(svc_db.clone(), rx))? {
            DispatchOutcome::ExecutedAsService => return Ok(()),
            DispatchOutcome::NotStartedByScm => {
                info!("Not launched by SCM; falling back to foreground console mode");
            }
        }
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let sig_tx = shutdown_tx.clone();
    std::thread::spawn(move || {
        if let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
            rt.block_on(async {
                if tokio::signal::ctrl_c().await.is_ok() {
                    let _ = sig_tx.send(true);
                }
            });
        }
    });

    run_engine_runtime(db_path, shutdown_rx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use chrono::Utc;
    use netlock_domain::{
        ActiveNetworkInfo, AppDiscovery, AppFamily, AppTrafficStats, DomainResult, EngineStatus,
        FirewallEngine, FirewallMode, NetworkAdapterKind, NetworkProfile, QuotaAction, QuotaPeriod,
        RuleAction, RuleRepository, SettingsRepository, SpeedLimiter, TrafficMonitor, UpdateBlocker,
        UpdateSnapshotRepository, WindowsUpdateBlockReport, WuServiceOutcome, WuServiceSnapshot,
        parent_folder, stable_app_id, stable_family_id,
    };
    use netlock_engine::OutboundAttemptEvent;
    use netlock_ipc::{IpcClientMessage, IpcRequest, IpcResponse, IpcServerMessage, decode_server_message, encode_line};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::windows::named_pipe::ClientOptions;

    struct FakeFirewall {
        removed: AtomicBool,
        applied_count: AtomicUsize,
    }
    impl FakeFirewall {
        fn new() -> Self {
            Self {
                removed: AtomicBool::new(false),
                applied_count: AtomicUsize::new(0),
            }
        }
    }
    impl FirewallEngine for FakeFirewall {
        fn apply_policy(
            &self,
            _mode: FirewallMode,
            _warp: bool,
            _wu: bool,
            _quota_cut: bool,
            families: &[AppFamily],
            session: &[String],
            scoped: &[String],
        ) -> DomainResult<usize> {
            self.removed.store(false, Ordering::SeqCst);
            let n = families.len() + session.len() + scoped.len() + 4;
            self.applied_count.store(n, Ordering::SeqCst);
            Ok(n)
        }
        fn remove_all_filters(&self) -> DomainResult<()> {
            self.removed.store(true, Ordering::SeqCst);
            self.applied_count.store(0, Ordering::SeqCst);
            Ok(())
        }
        fn status(&self) -> EngineStatus {
            EngineStatus {
                wfp_active: true,
                wfp_filter_count: self.applied_count.load(Ordering::SeqCst),
                etw_active: true,
                elevated: true,
                service_running: true,
                ..Default::default()
            }
        }
    }

    struct FakeTraffic;
    impl TrafficMonitor for FakeTraffic {
        fn snapshot_apps(&self) -> Vec<AppTrafficStats> {
            vec![]
        }
        fn snapshot_networks(&self) -> Vec<ActiveNetworkInfo> {
            vec![ActiveNetworkInfo {
                adapter_guid: "{TEST-WIFI}".into(),
                interface_name: "Test Wi-Fi".into(),
                friendly_name: "Wi-Fi".into(),
                ssid: Some("TestSSID".into()),
                kind: NetworkAdapterKind::Wifi,
                is_connected: true,
                is_vpn_or_warp: false,
                ipv4_addresses: vec!["192.168.1.10".into()],
                ipv6_addresses: vec![],
                assigned_profile_id: "net_test".into(),
                assigned_profile_name: "Test Net".into(),
                upload_bps: 100,
                download_bps: 500,
                upload_bytes_session: 0,
                download_bytes_session: 0,
            }]
        }
        fn is_etw_active(&self) -> bool {
            true
        }
    }

    struct FakeLimiter;
    impl SpeedLimiter for FakeLimiter {
        fn update_rules(&self, _families: &[AppFamily]) -> DomainResult<()> {
            Ok(())
        }
        fn clear_rules(&self) -> DomainResult<()> {
            Ok(())
        }
    }

    struct FakeDiscovery;
    impl AppDiscovery for FakeDiscovery {
        fn scan(&self, _include_icons: bool) -> DomainResult<Vec<AppFamily>> {
            Ok(vec![])
        }
    }

    struct FakeUpdateBlocker;
    impl UpdateBlocker for FakeUpdateBlocker {
        fn enable_update_block(
            &self,
            repo: &dyn UpdateSnapshotRepository,
        ) -> DomainResult<WindowsUpdateBlockReport> {
            repo.save_wu_snapshots(&[WuServiceSnapshot {
                service_name: "wuauserv".into(),
                original_start_type: 3,
                was_running: true,
                snapshot_taken_at: Utc::now(),
                blocked_by_netlock: true,
            }])?;
            Ok(WindowsUpdateBlockReport {
                enabled: true,
                wfp_rules_active: true,
                service_outcomes: vec![WuServiceOutcome {
                    service_name: "wuauserv".into(),
                    succeeded: true,
                    details: "stopped & disabled".into(),
                }],
                restored_from_snapshot: false,
            })
        }

        fn restore_update_services(
            &self,
            repo: &dyn UpdateSnapshotRepository,
        ) -> DomainResult<WindowsUpdateBlockReport> {
            let snaps = repo.load_wu_snapshots()?;
            let active = snaps.iter().any(|s| s.blocked_by_netlock);
            repo.mark_wu_snapshots_restored()?;
            Ok(WindowsUpdateBlockReport {
                enabled: false,
                wfp_rules_active: false,
                service_outcomes: vec![],
                restored_from_snapshot: active,
            })
        }
    }

    fn build_test_coordinator() -> (Arc<NetLockCoordinator>, Arc<SqliteStore>, Arc<FakeFirewall>) {
        let store = Arc::new(SqliteStore::open_in_memory().expect("open in-memory sqlite"));
        let fw = Arc::new(FakeFirewall::new());
        let coord = Arc::new(NetLockCoordinator::new(
            Arc::clone(&store),
            fw.clone(),
            Arc::new(FakeTraffic),
            Arc::new(FakeLimiter),
            Arc::new(FakeDiscovery),
            Arc::new(FakeUpdateBlocker),
            true,
        ));
        coord.bootstrap().expect("bootstrap");
        (coord, store, fw)
    }

    #[test]
    fn paused_mode_and_panic_reset_both_restore_windows_update_services() {
        let (coord, store, fw) = build_test_coordinator();

        // Enable Windows Update Block
        let rep = coord.set_update_block(true).expect("enable wu block");
        assert!(rep.enabled);
        assert!(store.load_wu_snapshots().unwrap().iter().any(|s| s.blocked_by_netlock));

        // 1) Disable blocking (Paused / إيقاف الحظر) MUST restore WU services atomically
        let paused = coord.set_firewall_mode(FirewallMode::Paused).expect("pause firewall");
        assert_eq!(paused.firewall_mode, FirewallMode::Paused);
        assert!(!paused.windows_update_block_enabled);
        assert!(paused.update_block_report.expect("wu report").restored_from_snapshot);
        assert!(fw.removed.load(Ordering::SeqCst));
        assert!(!store.load_wu_snapshots().unwrap().iter().any(|s| s.blocked_by_netlock));

        // Re-enable Update Block and verify Panic Reset ALSO restores WU services & WhitelistGuard
        coord.set_update_block(true).expect("re-enable wu block");
        let reset = coord.panic_reset().expect("panic reset");
        assert_eq!(reset.firewall_mode, FirewallMode::WhitelistGuard);
        assert!(reset.windows_update_restored.restored_from_snapshot);
        assert!(!store.load_wu_snapshots().unwrap().iter().any(|s| s.blocked_by_netlock));
    }

    #[test]
    fn ask_to_connect_and_quota_decisions_update_rules_and_profiles() {
        let (coord, store, _fw) = build_test_coordinator();

        // Insert a test network profile with Ask-to-Connect & Quota
        let net_prof = NetworkProfile {
            id: "net_test".into(),
            name: "Test Net".into(),
            is_default_unknown_policy: false,
            adapter_guid: Some("{TEST-WIFI}".into()),
            ssid: Some("TestSSID".into()),
            adapter_kind: NetworkAdapterKind::Wifi,
            auto_switch_mode: None,
            ask_to_connect_enabled: true,
            update_block_enabled: false,
            quota_enabled: true,
            quota_period: QuotaPeriod::Daily,
            quota_limit_bytes: 1_000,
            quota_action: QuotaAction::AskCutContinue,
            quota_cut_active: false,
            quota_continued_until: None,
            bytes_used_today: 0,
            bytes_used_month: 0,
            last_connected_at: None,
        };
        coord.upsert_network_profile(net_prof).expect("save profile");

        let mut ev_rx = coord.subscribe_events();
        coord.process_tick(vec![OutboundAttemptEvent {
            pid: 999,
            exe_path: r"C:\Tools\demo.exe".into(),
            remote_addr: "93.184.216.34".into(),
            remote_port: 443,
            protocol: "TCP".into(),
        }]);

        let mut prompt_id = None;
        while let Ok(ev) = ev_rx.try_recv() {
            if let netlock_ipc::IpcEvent::AskToConnect(p) = ev {
                prompt_id = Some(p.prompt_id);
            }
        }
        let pid = prompt_id.expect("ask-to-connect prompt emitted");
        let fam = coord
            .respond_ask_to_connect(&pid, netlock_domain::AskToConnectDecision::AllowWithFamily)
            .expect("respond ask")
            .expect("family created");
        assert_eq!(fam.action, RuleAction::Allow);

        // Verify activity log recorded network_profile_id and exe_path properly (never swapped)
        let ask_logs = store
            .list_activities(5, 0, Some(netlock_domain::ActivityEventKind::AskToConnectDecision))
            .unwrap();
        assert_eq!(ask_logs[0].network_profile_id.as_deref(), Some("net_test"));
        assert_eq!(ask_logs[0].exe_path.as_deref(), Some(r"c:\tools\demo.exe"));

        // Test update_settings logs accurate mode transition (WhitelistGuard -> MonitorOnly)
        let mut next_settings = store.load_settings().unwrap();
        next_settings.firewall_mode = FirewallMode::MonitorOnly;
        coord.update_settings(next_settings).expect("update settings mode");
        let mode_logs = store
            .list_activities(5, 0, Some(netlock_domain::ActivityEventKind::ModeChanged))
            .unwrap();
        assert!(mode_logs[0].details.contains("WhitelistGuard to MonitorOnly"));

        // Test Quota Cut -> Continue
        let cut_profile = coord
            .respond_quota_alert("alert-1", "net_test", netlock_domain::QuotaDecision::Cut)
            .expect("cut quota");
        assert!(cut_profile.quota_cut_active);

        let cont_profile = coord
            .respond_quota_alert("alert-2", "net_test", netlock_domain::QuotaDecision::Continue)
            .expect("continue quota");
        assert!(!cont_profile.quota_cut_active);
        assert!(cont_profile.quota_continued_until.is_some());
        assert_eq!(store.list_families().unwrap().len(), 1);
        let _ = (parent_folder(r"C:\Tools\demo.exe"), stable_app_id(r"C:\Tools\demo.exe"), stable_family_id(None, r"c:\tools"));
    }

    #[test]
    fn named_pipe_roundtrip_rpc_and_event_push() {
        let (coord, _store, _fw) = build_test_coordinator();
        let test_pipe = format!(r"\\.\pipe\NetLockServiceTest_{}", std::process::id());
        let (tx, rx) = watch::channel(false);

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("build test runtime");

        rt.block_on(async move {
            let srv_pipe = test_pipe.clone();
            let srv_coord = Arc::clone(&coord);
            let srv = tokio::spawn(async move {
                let _ = pipe_server::run_pipe_server(srv_pipe, srv_coord, rx).await;
            });

            // Wait briefly for server instance creation
            tokio::time::sleep(Duration::from_millis(80)).await;
            let client = ClientOptions::new().open(&test_pipe).expect("connect named pipe client");
            let (read_h, mut write_h) = tokio::io::split(client);
            let mut reader = BufReader::new(read_h);

            let ping = encode_line(&IpcClientMessage {
                id: "1".into(),
                request: IpcRequest::Ping,
            })
            .unwrap();
            write_h.write_all(ping.as_bytes()).await.unwrap();

            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            match decode_server_message(&line).unwrap() {
                IpcServerMessage::Response { id, ok, payload: Some(IpcResponse::Pong { protocol_version, .. }), .. } => {
                    assert_eq!(id, "1");
                    assert!(ok);
                    assert_eq!(protocol_version, netlock_ipc::PROTOCOL_VERSION);
                }
                other => panic!("unexpected ping response: {other:?}"),
            }

            let sub = encode_line(&IpcClientMessage {
                id: "2".into(),
                request: IpcRequest::SubscribeEvents,
            })
            .unwrap();
            write_h.write_all(sub.as_bytes()).await.unwrap();
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            assert!(matches!(
                decode_server_message(&line).unwrap(),
                IpcServerMessage::Response { ok: true, payload: Some(IpcResponse::Subscribed), .. }
            ));

            // Trigger event push via mode change
            coord.set_firewall_mode(FirewallMode::MonitorOnly).unwrap();
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            assert!(matches!(
                decode_server_message(&line).unwrap(),
                IpcServerMessage::Event { .. }
            ));

            let _ = tx.send(true);
            let _ = srv.await;
        });
    }

    #[test]
    fn emits_engine_status_on_wfp_error_and_discovers_new_running_apps() {
        use std::collections::HashSet;
        use netlock_domain::{
            AppExecutable, AppGroupingReason, DiscoverySource, DomainError, HistoryGranularity,
            SpeedLimitRule,
        };
        use netlock_ipc::IpcEvent;

        struct FailingFirewall {
            fail: AtomicBool,
            applied: AtomicUsize,
        }
        impl FirewallEngine for FailingFirewall {
            fn apply_policy(
                &self,
                _mode: FirewallMode,
                _warp: bool,
                _wu: bool,
                _quota: bool,
                families: &[AppFamily],
                _session: &[String],
                _scoped: &[String],
            ) -> DomainResult<usize> {
                if self.fail.load(Ordering::SeqCst) {
                    return Err(DomainError::Engine("mock 0x80320027 mismatch".into()));
                }
                let count = families.len() + 2;
                self.applied.store(count, Ordering::SeqCst);
                Ok(count)
            }
            fn remove_all_filters(&self) -> DomainResult<()> {
                self.applied.store(0, Ordering::SeqCst);
                Ok(())
            }
            fn status(&self) -> EngineStatus {
                let failing = self.fail.load(Ordering::SeqCst);
                EngineStatus {
                    wfp_active: true,
                    wfp_filter_count: if failing { 0 } else { self.applied.load(Ordering::SeqCst) },
                    last_error: if failing {
                        Some("mock 0x80320027 mismatch".into())
                    } else {
                        None
                    },
                    ..Default::default()
                }
            }
        }

        struct LiveTestDiscovery(AtomicBool);
        impl AppDiscovery for LiveTestDiscovery {
            fn scan(&self, _icons: bool) -> DomainResult<Vec<AppFamily>> {
                Ok(vec![])
            }
            fn scan_running_missing(
                &self,
                known_exe_ids: &HashSet<String>,
                _icons: bool,
            ) -> DomainResult<Vec<AppFamily>> {
                if !self.0.load(Ordering::SeqCst) {
                    return Ok(vec![]);
                }
                let exe_path = r"C:\Users\AMMAR\AppData\Local\Programs\Antigravity\Antigravity.exe".to_string();
                let exe_id = stable_app_id(&exe_path);
                if known_exe_ids.contains(&exe_id) {
                    return Ok(vec![]);
                }
                let root = r"c:\users\ammar\appdata\local\programs\antigravity".to_string();
                let fam_id = stable_family_id(None, &root);
                let now = Utc::now();
                Ok(vec![AppFamily {
                    id: fam_id.clone(),
                    name: "Antigravity".into(),
                    publisher: None,
                    publisher_verified: false,
                    install_root: root.clone(),
                    icon_base64: None,
                    action: RuleAction::Block,
                    speed_limit: SpeedLimitRule::default(),
                    executables: vec![AppExecutable {
                        id: exe_id,
                        family_id: fam_id,
                        name: "Antigravity".into(),
                        exe_path,
                        install_dir: root,
                        publisher: None,
                        publisher_verified: false,
                        product_name: Some("Antigravity".into()),
                        version: None,
                        icon_base64: None,
                        action: RuleAction::Block,
                        speed_limit: SpeedLimitRule::default(),
                        grouping_reason: AppGroupingReason::Root,
                        parent_exe_id: None,
                        is_running: true,
                        active_pids: vec![9001],
                        is_system_critical: false,
                        is_windows_update_component: false,
                        discovery_source: DiscoverySource::RunningProcess,
                        process_role: netlock_domain::ProcessRole::Application,
                        partial_guardrail_note: None,
                        network_capable: true,
                        first_seen_at: now,
                        last_seen_at: now,
                    }],
                    scoped_runtimes: vec![],
                    is_system_group: false,
                }])
            }
        }

        let store = Arc::new(SqliteStore::open_in_memory().expect("open sqlite"));
        let fw = Arc::new(FailingFirewall {
            fail: AtomicBool::new(true),
            applied: AtomicUsize::new(0),
        });
        let disc = Arc::new(LiveTestDiscovery(AtomicBool::new(false)));
        let coord = Arc::new(NetLockCoordinator::new(
            Arc::clone(&store),
            fw.clone(),
            Arc::new(FakeTraffic),
            Arc::new(FakeLimiter),
            disc.clone(),
            Arc::new(FakeUpdateBlocker),
            true,
        ));
        coord.bootstrap().expect("bootstrap");

        let mut rx = coord.subscribe_events();
        let _ = coord.set_warp_dns_guard(false).expect("trigger reapply failure");
        let mut saw_error_status = false;
        while let Ok(ev) = rx.try_recv() {
            if let IpcEvent::EngineStatusChanged(st) = ev {
                if st.last_error.as_deref() == Some("mock 0x80320027 mismatch") {
                    saw_error_status = true;
                }
            }
        }
        assert!(saw_error_status, "EngineStatusChanged must broadcast last_error");

        // Now turn firewall healthy and launch a newly opened app; every 4 ticks discovers it cleanly!
        fw.fail.store(false, Ordering::SeqCst);
        disc.0.store(true, Ordering::SeqCst);
        for _ in 0..4 {
            coord.process_tick(vec![]);
        }
        let families = store.list_families().expect("families after auto-discovery");
        assert!(families.iter().any(|f| f.name == "Antigravity"));

        // Verify GetUsageSummary IPC request routes through controller cleanly
        let resp = coord
            .handle_request(IpcRequest::GetUsageSummary {
                start_time: Utc::now() - chrono::Duration::hours(1),
                end_time: Utc::now() + chrono::Duration::minutes(5),
                network_profile_id: None,
                app_id: None,
            })
            .expect("get_usage_summary");
        assert!(matches!(
            resp,
            IpcResponse::UsageSummary(s) if s.granularity_used == HistoryGranularity::Minute
        ));
    }

    #[test]
    fn upserting_active_network_profile_applies_mode_and_update_block_symmetrically() {
        let (coord, store, _fw) = build_test_coordinator();

        let mut profile = NetworkProfile {
            id: "net_test".into(),
            name: "Test Net".into(),
            is_default_unknown_policy: false,
            adapter_guid: Some("{TEST-WIFI}".into()),
            ssid: Some("TestSSID".into()),
            adapter_kind: NetworkAdapterKind::Wifi,
            auto_switch_mode: Some(FirewallMode::MonitorOnly),
            ask_to_connect_enabled: true,
            update_block_enabled: true,
            quota_enabled: false,
            quota_period: QuotaPeriod::Daily,
            quota_limit_bytes: 0,
            quota_action: QuotaAction::AskCutContinue,
            quota_cut_active: false,
            quota_continued_until: None,
            bytes_used_today: 0,
            bytes_used_month: 0,
            last_connected_at: None,
        };
        coord.upsert_network_profile(profile.clone()).expect("upsert active profile on");
        let after_on = store.load_settings().expect("settings after enable");
        assert_eq!(after_on.firewall_mode, FirewallMode::MonitorOnly);
        assert!(after_on.windows_update_block_enabled);

        // Toggle update_block_enabled -> false & mode -> WhitelistGuard symmetrically
        profile.update_block_enabled = false;
        profile.auto_switch_mode = Some(FirewallMode::WhitelistGuard);
        coord.upsert_network_profile(profile).expect("upsert active profile off");
        let after_off = store.load_settings().expect("settings after disable");
        assert_eq!(after_off.firewall_mode, FirewallMode::WhitelistGuard);
        assert!(!after_off.windows_update_block_enabled);
    }

    #[test]
    fn process_tick_auto_switch_to_paused_profile_emits_settings_changed_before_network_changed() {
        use netlock_ipc::IpcEvent;

        let (coord, store, _fw) = build_test_coordinator();

        let paused_profile = NetworkProfile {
            id: "net_paused_wifi".into(),
            name: "Trusted Paused Wi-Fi".into(),
            is_default_unknown_policy: false,
            adapter_guid: Some("{TEST-WIFI}".into()),
            ssid: Some("TestSSID".into()),
            adapter_kind: NetworkAdapterKind::Wifi,
            auto_switch_mode: Some(FirewallMode::Paused),
            ask_to_connect_enabled: false,
            update_block_enabled: false,
            quota_enabled: false,
            quota_period: QuotaPeriod::Daily,
            quota_limit_bytes: 0,
            quota_action: QuotaAction::AskCutContinue,
            quota_cut_active: false,
            quota_continued_until: None,
            bytes_used_today: 0,
            bytes_used_month: 0,
            last_connected_at: None,
        };
        store
            .upsert_network_profile(&paused_profile)
            .expect("seed paused profile");

        let mut rx = coord.subscribe_events();
        coord.process_tick(vec![]);

        let mut events = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            events.push(ev);
        }

        let settings_idx = events
            .iter()
            .position(|ev| {
                matches!(
                    ev,
                    IpcEvent::SettingsChanged(s) if s.firewall_mode == FirewallMode::Paused
                )
            })
            .expect("expected IpcEvent::SettingsChanged with FirewallMode::Paused");

        let net_idx = events
            .iter()
            .position(|ev| {
                matches!(
                    ev,
                    IpcEvent::NetworkChanged { applied_profile, .. }
                        if applied_profile.id == "net_paused_wifi"
                )
            })
            .expect("expected IpcEvent::NetworkChanged for seeded profile");

        assert!(
            settings_idx < net_idx,
            "SettingsChanged ({settings_idx}) must be emitted before NetworkChanged ({net_idx})"
        );
        assert_eq!(
            store.load_settings().expect("persisted settings").firewall_mode,
            FirewallMode::Paused
        );
    }

    #[test]
    fn restart_seeds_persisted_usage_in_all_modes_without_double_counting_or_rate_spike() {
        use netlock_domain::{AppExecutable, AppGroupingReason, DiscoverySource, ProcessRole, SpeedLimitRule};
        use parking_lot::Mutex;

        struct StatefulMockTraffic {
            apps: Mutex<Vec<AppTrafficStats>>,
        }
        impl StatefulMockTraffic {
            fn new(initial: Vec<AppTrafficStats>) -> Self {
                Self {
                    apps: Mutex::new(initial),
                }
            }
            fn add_bytes(&self, app_id: &str, ul: u64, dl: u64) {
                let mut guard = self.apps.lock();
                if let Some(a) = guard.iter_mut().find(|a| a.app_id == app_id) {
                    a.upload_bytes_total += ul;
                    a.download_bytes_total += dl;
                    a.upload_bytes_active_network += ul;
                    a.download_bytes_active_network += dl;
                    a.upload_bps = ul;
                    a.download_bps = dl;
                }
            }
        }
        impl TrafficMonitor for StatefulMockTraffic {
            fn snapshot_apps(&self) -> Vec<AppTrafficStats> {
                self.apps.lock().clone()
            }
            fn snapshot_networks(&self) -> Vec<ActiveNetworkInfo> {
                FakeTraffic.snapshot_networks()
            }
            fn is_etw_active(&self) -> bool {
                true
            }
            fn seed_persisted_usage(&self, seeded: &[AppTrafficStats]) {
                let mut guard = self.apps.lock();
                for s in seeded {
                    if let Some(existing) = guard.iter_mut().find(|a| a.app_id == s.app_id) {
                        existing.upload_bytes_total += s.upload_bytes_total;
                        existing.download_bytes_total += s.download_bytes_total;
                        existing.upload_bytes_active_network += s.upload_bytes_active_network;
                        existing.download_bytes_active_network += s.download_bytes_active_network;
                    } else {
                        let mut seeded_entry = s.clone();
                        seeded_entry.upload_bps = 0;
                        seeded_entry.download_bps = 0;
                        guard.push(seeded_entry);
                    }
                }
            }
        }

        let tmp_db = std::env::temp_dir().join(format!(
            "netlock_usage_continuity_{}_{}.db",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let exe_path = r"C:\Program Files\Mozilla Firefox\firefox.exe";
        let app_id = stable_app_id(exe_path);
        let fam_id = stable_family_id(Some("Mozilla"), &parent_folder(exe_path));
        let now = Utc::now();

        // Session 1: persist initial traffic via tick + sub-second traffic via shutdown flush
        {
            let store1 = Arc::new(SqliteStore::open_file(&tmp_db).expect("open db session 1"));
            store1
                .upsert_family(&AppFamily {
                    id: fam_id.clone(),
                    name: "Firefox".into(),
                    publisher: Some("Mozilla".into()),
                    publisher_verified: true,
                    install_root: parent_folder(exe_path),
                    icon_base64: None,
                    action: RuleAction::Allow,
                    speed_limit: SpeedLimitRule::default(),
                    executables: vec![AppExecutable {
                        id: app_id.clone(),
                        family_id: fam_id.clone(),
                        name: "firefox.exe".into(),
                        exe_path: exe_path.into(),
                        install_dir: parent_folder(exe_path),
                        publisher: Some("Mozilla".into()),
                        publisher_verified: true,
                        product_name: None,
                        version: None,
                        icon_base64: None,
                        action: RuleAction::Allow,
                        speed_limit: SpeedLimitRule::default(),
                        grouping_reason: AppGroupingReason::Root,
                        parent_exe_id: None,
                        is_running: false,
                        active_pids: vec![],
                        is_system_critical: false,
                        is_windows_update_component: false,
                        discovery_source: DiscoverySource::ProgramFiles,
                        process_role: ProcessRole::Application,
                        partial_guardrail_note: None,
                        network_capable: true,
                        first_seen_at: now,
                        last_seen_at: now,
                    }],
                    scoped_runtimes: vec![],
                    is_system_group: false,
                })
                .expect("seed family");

            let traffic1 = Arc::new(StatefulMockTraffic::new(vec![AppTrafficStats {
                app_id: app_id.clone(),
                exe_path: exe_path.into(),
                family_id: fam_id.clone(),
                upload_bps: 1_500,
                download_bps: 12_000,
                upload_bytes_active_network: 1_500,
                download_bytes_active_network: 12_000,
                upload_bytes_total: 1_500,
                download_bytes_total: 12_000,
                active_connections: 1,
                blocked_attempt_bytes: 0,
            }]));

            let coord1 = NetLockCoordinator::new(
                Arc::clone(&store1),
                Arc::new(FakeFirewall::new()),
                traffic1.clone(),
                Arc::new(FakeLimiter),
                Arc::new(FakeDiscovery),
                Arc::new(FakeUpdateBlocker),
                true,
            );
            coord1.bootstrap().expect("bootstrap 1");
            coord1.process_tick(vec![]);

            // Sub-second usage accrued right before installer/service stop
            traffic1.add_bytes(&app_id, 300, 1_000);
            coord1.flush_usage_on_shutdown();
        }

        // Session 2: Simulate service restart AFTER switching to Paused mode
        {
            let store2 = Arc::new(SqliteStore::open_file(&tmp_db).expect("reopen db session 2"));
            let mut settings = store2.load_settings().expect("load settings 2");
            settings.firewall_mode = FirewallMode::Paused;
            store2.save_settings(&settings).expect("save paused mode");

            let traffic2 = Arc::new(StatefulMockTraffic::new(vec![]));
            let coord2 = NetLockCoordinator::new(
                Arc::clone(&store2),
                Arc::new(FakeFirewall::new()),
                traffic2.clone(),
                Arc::new(FakeLimiter),
                Arc::new(FakeDiscovery),
                Arc::new(FakeUpdateBlocker),
                true,
            );
            coord2.bootstrap().expect("bootstrap 2 in Paused mode");

            // Even in Paused mode, live snapshot must be seeded with 1800 / 13000 and 0 B/s
            let seeded_apps = traffic2.snapshot_apps();
            assert_eq!(seeded_apps.len(), 1);
            assert_eq!(seeded_apps[0].upload_bytes_total, 1_800);
            assert_eq!(seeded_apps[0].download_bytes_total, 13_000);
            assert_eq!(seeded_apps[0].upload_bps, 0);
            assert_eq!(seeded_apps[0].download_bps, 0);

            // Tick with no new bytes must NOT double-count existing SQLite history
            coord2.process_tick(vec![]);
            let summary_no_delta = store2
                .query_usage_summary(
                    now - chrono::Duration::days(1),
                    now + chrono::Duration::days(1),
                    None,
                    Some(&app_id),
                )
                .expect("summary after idle tick");
            assert_eq!(summary_no_delta.total_upload_bytes, 1_800);
            assert_eq!(summary_no_delta.total_download_bytes, 13_000);

            // New post-restart delta adds incrementally on top of seeded total
            traffic2.add_bytes(&app_id, 200, 500);
            coord2.process_tick(vec![]);
            let summary_after_live = store2
                .query_usage_summary(
                    now - chrono::Duration::days(1),
                    now + chrono::Duration::days(1),
                    None,
                    Some(&app_id),
                )
                .expect("summary after live tick");
            assert_eq!(summary_after_live.total_upload_bytes, 2_000);
            assert_eq!(summary_after_live.total_download_bytes, 13_500);
        }

        let _ = std::fs::remove_file(&tmp_db);
    }

    #[test]
    fn build_snapshot_and_rule_updates_populate_live_running_pids() {
        use netlock_domain::{AppExecutable, AppGroupingReason, DiscoverySource, ProcessRole, SpeedLimitRule};

        let (coord, store, _fw) = build_test_coordinator();
        let raw_exe = std::env::current_exe().expect("current test exe");
        let self_exe = std::fs::canonicalize(&raw_exe).unwrap_or(raw_exe);
        let self_str = self_exe.to_string_lossy().into_owned();
        let norm_self = netlock_domain::normalize_windows_path(&self_str);
        let root = parent_folder(&norm_self);
        let fam_id = stable_family_id(None, &root);
        let exe_id = stable_app_id(&norm_self);
        let now = Utc::now();

        store
            .upsert_family(&AppFamily {
                id: fam_id.clone(),
                name: "TestRunner".into(),
                publisher: None,
                publisher_verified: false,
                install_root: root.clone(),
                icon_base64: None,
                action: RuleAction::Block,
                speed_limit: SpeedLimitRule::default(),
                executables: vec![AppExecutable {
                    id: exe_id.clone(),
                    family_id: fam_id.clone(),
                    name: "test_runner.exe".into(),
                    exe_path: norm_self,
                    install_dir: root,
                    publisher: None,
                    publisher_verified: false,
                    product_name: None,
                    version: None,
                    icon_base64: None,
                    action: RuleAction::Block,
                    speed_limit: SpeedLimitRule::default(),
                    grouping_reason: AppGroupingReason::Root,
                    parent_exe_id: None,
                    is_running: false,
                    active_pids: vec![],
                    is_system_critical: false,
                    is_windows_update_component: false,
                    discovery_source: DiscoverySource::ProgramFiles,
                    process_role: ProcessRole::Application,
                    partial_guardrail_note: None,
                    network_capable: false,
                    first_seen_at: now,
                    last_seen_at: now,
                }],
                scoped_runtimes: vec![],
                is_system_group: false,
            })
            .expect("seed current process family");

        let my_pid = std::process::id();
        let snap = coord.build_snapshot().expect("build snapshot");
        let snap_fam = snap.families.iter().find(|f| f.id == fam_id).expect("family in snapshot");
        assert!(snap_fam.executables[0].is_running);
        assert!(snap_fam.executables[0].active_pids.contains(&my_pid));
        assert!(!snap_fam.executables[0].network_capable);

        let updated = coord
            .set_family_rule(&fam_id, RuleAction::Allow)
            .expect("set family rule");
        assert!(updated.executables[0].is_running);
        assert!(updated.executables[0].active_pids.contains(&my_pid));
        assert!(updated.executables[0].network_capable);
    }
}
