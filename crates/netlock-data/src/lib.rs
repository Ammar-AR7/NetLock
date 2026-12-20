pub mod schema;
pub mod sqlite;
pub mod store;

pub use store::SqliteStore;

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use netlock_domain::{
        ActivityEventKind, ActivityLogEntry, AppExecutable, AppFamily, AppGroupingReason,
        AppSettings, DEFAULT_UNKNOWN_NETWORK_PROFILE_ID, DiscoverySource, FirewallMode,
        HistoryGranularity, NetworkAdapterKind, NetworkProfile, ProcessRole, QuotaAction,
        QuotaPeriod, RuleAction, RuleRepository, SettingsRepository, SpeedLimitRule,
        TrafficHistoryBucket, TrafficPriority, TrafficRepository, UpdateSnapshotRepository,
        WuServiceSnapshot, parent_folder, stable_app_id, stable_family_id,
    };

    #[test]
    fn seeds_default_unknown_network_and_settings() {
        let store = SqliteStore::open_in_memory().expect("open memory sqlite");
        let default_net = store
            .get_network_profile(DEFAULT_UNKNOWN_NETWORK_PROFILE_ID)
            .expect("query default net")
            .expect("default unknown policy must exist");
        assert!(default_net.is_default_unknown_policy);
        assert_eq!(default_net.auto_switch_mode, Some(FirewallMode::WhitelistGuard));

        let settings = store.load_settings().expect("load settings");
        assert_eq!(settings.firewall_mode, FirewallMode::WhitelistGuard);
    }

    #[test]
    fn persists_app_families_and_child_trees() {
        let store = SqliteStore::open_in_memory().expect("open memory sqlite");
        let now = Utc::now();
        let exe_path = r"C:\Program Files\Demo\demo.exe";
        let child_path = r"C:\Program Files\Demo\helper.exe";
        let fam_id = stable_family_id(Some("Demo Corp"), &parent_folder(exe_path));
        let root_id = stable_app_id(exe_path);
        let child_id = stable_app_id(child_path);

        let family = AppFamily {
            id: fam_id.clone(),
            name: "Demo Suite".into(),
            publisher: Some("Demo Corp".into()),
            publisher_verified: true,
            install_root: parent_folder(exe_path),
            icon_base64: Some("data:image/png;base64,AAAA".into()),
            action: RuleAction::Allow,
            speed_limit: SpeedLimitRule {
                download_kbps: Some(1024),
                upload_kbps: Some(512),
                priority: TrafficPriority::High,
            },
            executables: vec![
                AppExecutable {
                    id: root_id.clone(),
                    family_id: fam_id.clone(),
                    name: "demo.exe".into(),
                    exe_path: exe_path.into(),
                    install_dir: parent_folder(exe_path),
                    publisher: Some("Demo Corp".into()),
                    publisher_verified: true,
                    product_name: Some("Demo".into()),
                    version: Some("1.2.3".into()),
                    icon_base64: None,
                    action: RuleAction::Allow,
                    speed_limit: SpeedLimitRule::default(),
                    grouping_reason: AppGroupingReason::Root,
                    parent_exe_id: None,
                    active_pids: vec![],
                    is_running: false,
                    is_system_critical: false,
                    is_windows_update_component: false,
                    discovery_source: DiscoverySource::ProgramFiles,
                    process_role: ProcessRole::Application,
                    partial_guardrail_note: None,
                    network_capable: true,
                    first_seen_at: now,
                    last_seen_at: now,
                },
                AppExecutable {
                    id: child_id.clone(),
                    family_id: fam_id.clone(),
                    name: "helper.exe".into(),
                    exe_path: child_path.into(),
                    install_dir: parent_folder(child_path),
                    publisher: Some("Demo Corp".into()),
                    publisher_verified: true,
                    product_name: Some("Demo".into()),
                    version: Some("1.2.3".into()),
                    icon_base64: None,
                    action: RuleAction::Inherit,
                    speed_limit: SpeedLimitRule::default(),
                    grouping_reason: AppGroupingReason::ChildProcess {
                        parent_pid: 100,
                        child_pid: 200,
                    },
                    parent_exe_id: Some(root_id),
                    active_pids: vec![],
                    is_running: false,
                    is_system_critical: false,
                    is_windows_update_component: false,
                    discovery_source: DiscoverySource::RunningProcess,
                    process_role: ProcessRole::Helper,
                    partial_guardrail_note: Some("test note".into()),
                    network_capable: true,
                    first_seen_at: now,
                    last_seen_at: now,
                },
            ],
            scoped_runtimes: vec![],
            is_system_group: false,
        };

        store.upsert_family(&family).expect("upsert family");
        let loaded = store
            .get_family(&fam_id)
            .expect("get family")
            .expect("family found");
        assert_eq!(loaded.executables.len(), 2);
        assert_eq!(loaded.effective_action_for(&child_id), RuleAction::Allow);
        assert_eq!(loaded.speed_limit.download_kbps, Some(1024));
        assert_eq!(loaded.executables[1].process_role, ProcessRole::Helper);
        assert_eq!(loaded.executables[1].partial_guardrail_note.as_deref(), Some("test note"));
    }

    #[test]
    fn persists_network_profiles_and_quota_counters() {
        let store = SqliteStore::open_in_memory().expect("open memory sqlite");
        let now = Utc::now();
        let profile = NetworkProfile {
            id: "wifi_home".into(),
            name: "Home Wi-Fi".into(),
            is_default_unknown_policy: false,
            adapter_guid: Some("{1111-2222}".into()),
            ssid: Some("MyHome".into()),
            adapter_kind: NetworkAdapterKind::Wifi,
            auto_switch_mode: Some(FirewallMode::WhitelistGuard),
            ask_to_connect_enabled: true,
            update_block_enabled: true,
            quota_enabled: true,
            quota_period: QuotaPeriod::Daily,
            quota_limit_bytes: 2_000,
            quota_action: QuotaAction::AskCutContinue,
            quota_cut_active: false,
            quota_continued_until: None,
            bytes_used_today: 0,
            bytes_used_month: 0,
            last_connected_at: Some(now),
        };
        store.upsert_network_profile(&profile).expect("save profile");
        let updated = store
            .record_network_bytes("wifi_home", 2_500, now)
            .expect("record bytes")
            .expect("profile exists");
        assert_eq!(updated.bytes_used_today, 2_500);
        assert!(updated.should_trigger_quota(now));

        assert!(store.delete_network_profile(DEFAULT_UNKNOWN_NETWORK_PROFILE_ID).is_err());
    }

    #[test]
    fn accumulates_traffic_history_and_activity_logs() {
        let store = SqliteStore::open_in_memory().expect("open memory sqlite");
        let hour = Utc::now();
        let bucket = TrafficHistoryBucket {
            bucket_start: hour,
            granularity: HistoryGranularity::Hourly,
            app_id: Some("app_a".into()),
            network_profile_id: Some(DEFAULT_UNKNOWN_NETWORK_PROFILE_ID.into()),
            upload_bytes: 100,
            download_bytes: 250,
        };
        store.record_traffic_bucket(&bucket).expect("bucket 1");
        store.record_traffic_bucket(&bucket).expect("bucket 2");
        let queried = store
            .query_traffic_history(Some("app_a"), None, HistoryGranularity::Hourly, 10)
            .expect("query history");
        assert_eq!(queried.len(), 1);
        assert_eq!(queried[0].upload_bytes, 200);
        assert_eq!(queried[0].download_bytes, 500);

        let id = store
            .append_activity(&ActivityLogEntry {
                id: 0,
                timestamp: hour,
                event_kind: ActivityEventKind::ConnectionBlocked,
                app_id: Some("app_a".into()),
                app_name: Some("test.exe".into()),
                exe_path: Some(r"C:\test.exe".into()),
                network_profile_id: None,
                remote_addr: Some("8.8.8.8".into()),
                remote_port: Some(443),
                protocol: Some("TCP".into()),
                details: "blocked".into(),
            })
            .expect("append activity");
        assert!(id > 0);
        let logs = store
            .list_activities(10, 0, Some(ActivityEventKind::ConnectionBlocked))
            .expect("list logs");
        assert_eq!(logs.len(), 1);
    }

    #[test]
    fn preserves_original_wu_snapshot_until_restored() {
        let store = SqliteStore::open_in_memory().expect("open memory sqlite");
        let now = Utc::now();
        let snap = WuServiceSnapshot {
            service_name: "wuauserv".into(),
            original_start_type: 3,
            was_running: true,
            snapshot_taken_at: now,
            blocked_by_netlock: true,
        };
        store.save_wu_snapshots(&[snap]).expect("save initial snapshot");

        // Re-saving while still blocked must NOT overwrite original_start_type with disabled (4)!
        let disabled_snap = WuServiceSnapshot {
            service_name: "wuauserv".into(),
            original_start_type: 4,
            was_running: false,
            snapshot_taken_at: now,
            blocked_by_netlock: true,
        };
        store.save_wu_snapshots(&[disabled_snap]).expect("re-save snapshot");

        let loaded = store.load_wu_snapshots().expect("load snapshots");
        assert_eq!(loaded[0].original_start_type, 3);
        assert!(loaded[0].was_running);
        assert!(loaded[0].blocked_by_netlock);

        store.mark_wu_snapshots_restored().expect("mark restored");
        let after = store.load_wu_snapshots().expect("load after restore");
        assert!(!after[0].blocked_by_netlock);

        let custom = AppSettings {
            theme_mode: "light".into(),
            ..Default::default()
        };
        store.save_settings(&custom).expect("save settings");
        assert_eq!(store.load_settings().expect("reload settings").theme_mode, "light");
    }

    #[test]
    fn queries_usage_summary_across_granularities_and_prunes_old_minute_buckets() {
        let store = SqliteStore::open_in_memory().expect("open memory sqlite");
        let now = Utc::now();
        let t1 = now - chrono::Duration::minutes(20);
        let t2 = now - chrono::Duration::minutes(5);
        let old_min = now - chrono::Duration::days(8);

        for (ts, gran, app, net, ul, dl) in [
            (old_min, HistoryGranularity::Minute, "app_a", "wifi_1", 999, 999),
            (t1, HistoryGranularity::Minute, "app_a", "wifi_1", 100, 500),
            (t2, HistoryGranularity::Minute, "app_a", "wifi_2", 50, 200),
            (t2, HistoryGranularity::Minute, "app_b", "wifi_1", 300, 100),
            (t1, HistoryGranularity::Hourly, "app_a", "wifi_1", 1000, 5000),
            (t1, HistoryGranularity::Daily, "app_a", "wifi_1", 10000, 50000),
        ] {
            store
                .record_traffic_bucket(&TrafficHistoryBucket {
                    bucket_start: ts,
                    granularity: gran,
                    app_id: Some(app.into()),
                    network_profile_id: Some(net.into()),
                    upload_bytes: ul,
                    download_bytes: dl,
                })
                .expect("record bucket");
        }

        // <= 6h selects Minute granularity and aggregates across networks with per-app bounds
        let summary_1h = store
            .query_usage_summary(now - chrono::Duration::hours(1), now, None, None)
            .expect("1h summary");
        assert_eq!(summary_1h.granularity_used, HistoryGranularity::Minute);
        assert_eq!(summary_1h.total_upload_bytes, 450);
        assert_eq!(summary_1h.total_download_bytes, 800);
        assert_eq!(summary_1h.per_app.len(), 2);
        let app_a = summary_1h.per_app.iter().find(|a| a.app_id == "app_a").unwrap();
        assert_eq!(app_a.upload_bytes, 150);
        assert_eq!(app_a.download_bytes, 700);
        assert_eq!(app_a.first_bucket_at, Some(t1));
        assert_eq!(app_a.last_bucket_at, Some(t2));
        assert_eq!(summary_1h.buckets.len(), 2);

        // 7d selects Hourly, 30d selects Daily
        let summary_7d = store
            .query_usage_summary(now - chrono::Duration::days(7), now, None, Some("app_a"))
            .expect("7d summary");
        assert_eq!(summary_7d.granularity_used, HistoryGranularity::Hourly);
        assert_eq!(summary_7d.total_download_bytes, 5000);

        let summary_30d = store
            .query_usage_summary(now - chrono::Duration::days(30), now, None, Some("app_a"))
            .expect("30d summary");
        assert_eq!(summary_30d.granularity_used, HistoryGranularity::Daily);
        assert_eq!(summary_30d.total_download_bytes, 50000);

        // Prune minute buckets older than 7 days
        let pruned = store
            .prune_traffic_history(HistoryGranularity::Minute, now - chrono::Duration::days(7))
            .expect("prune old minute buckets");
        assert_eq!(pruned, 1);
    }

    #[test]
    fn v2_migration_preserves_per_exe_rules_and_prunes_orphaned_families() {
        let db = crate::sqlite::SqliteDb::open_in_memory().expect("open raw sqlite");
        db.execute_batch(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
             INSERT INTO schema_migrations VALUES (1, datetime('now'));
             CREATE TABLE app_families (
                 id TEXT PRIMARY KEY, name TEXT NOT NULL, publisher TEXT,
                 publisher_verified INTEGER NOT NULL DEFAULT 0, install_root TEXT NOT NULL,
                 icon_base64 TEXT, action TEXT NOT NULL, download_kbps INTEGER,
                 upload_kbps INTEGER, priority TEXT NOT NULL DEFAULT 'normal'
             );
             CREATE TABLE app_executables (
                 id TEXT PRIMARY KEY, family_id TEXT NOT NULL, name TEXT NOT NULL,
                 exe_path TEXT NOT NULL UNIQUE, install_dir TEXT NOT NULL, publisher TEXT,
                 publisher_verified INTEGER NOT NULL DEFAULT 0, product_name TEXT,
                 version TEXT, icon_base64 TEXT, action TEXT NOT NULL,
                 download_kbps INTEGER, upload_kbps INTEGER, priority TEXT NOT NULL DEFAULT 'normal',
                 grouping_reason_json TEXT NOT NULL, parent_exe_id TEXT,
                 is_system_critical INTEGER NOT NULL DEFAULT 0,
                 is_windows_update_component INTEGER NOT NULL DEFAULT 0,
                 discovery_source TEXT NOT NULL, first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL
             );
             INSERT INTO app_families VALUES ('fam_bad', 'Microsoft Operating System', NULL, 0, 'c:\\windows\\system32', NULL, 'block', NULL, NULL, 'normal');
             INSERT INTO app_executables VALUES ('app_u', 'fam_bad', 'Unigram.exe', 'C:\\Program Files\\WindowsApps\\Unigram\\Unigram.exe', 'C:\\Program Files\\WindowsApps\\Unigram', NULL, 0, NULL, NULL, NULL, 'allow', 512, NULL, 'high', '{\"kind\":\"root\"}', NULL, 0, 0, 'program_files', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');",
        )
        .expect("seed v1 tables");

        let store = SqliteStore::from_db(db).expect("migrate v1 -> v2");
        assert!(store.take_v2_rescan_needed());
        assert!(store.list_families().expect("wiped legacy buckets").is_empty());

        let overrides = store.load_preserved_overrides().expect("load preserved overrides");
        let saved = overrides
            .get(r"c:\program files\windowsapps\unigram\unigram.exe")
            .expect("explicit allow preserved");
        assert_eq!(saved.0, RuleAction::Allow);
        assert_eq!(saved.1.download_kbps, Some(512));
        assert_eq!(saved.1.priority, TrafficPriority::High);

        // Upsert an orphan empty family + verify prune_orphaned_families cleans it up
        store
            .upsert_family(&AppFamily {
                id: "fam_orphan".into(),
                name: "Orphan".into(),
                publisher: None,
                publisher_verified: false,
                install_root: "c:\\orphan".into(),
                icon_base64: None,
                action: RuleAction::Block,
                speed_limit: SpeedLimitRule::default(),
                executables: vec![],
                scoped_runtimes: vec![],
                is_system_group: false,
            })
            .expect("insert orphan");
        assert_eq!(store.prune_orphaned_families().expect("prune orphan"), 1);
        assert!(store.list_families().unwrap().is_empty());
    }

    #[test]
    fn v3_migration_preserves_family_rules_skips_build_scripts_and_persists_new_flags() {
        let db = crate::sqlite::SqliteDb::open_in_memory().expect("open raw sqlite");
        db.execute_batch(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
             INSERT INTO schema_migrations VALUES (1, datetime('now'));
             INSERT INTO schema_migrations VALUES (2, datetime('now'));
             CREATE TABLE app_families (
                 id TEXT PRIMARY KEY, name TEXT NOT NULL, publisher TEXT,
                 publisher_verified INTEGER NOT NULL DEFAULT 0, install_root TEXT NOT NULL,
                 icon_base64 TEXT, action TEXT NOT NULL, download_kbps INTEGER,
                 upload_kbps INTEGER, priority TEXT NOT NULL DEFAULT 'normal'
             );
             CREATE TABLE app_executables (
                 id TEXT PRIMARY KEY, family_id TEXT NOT NULL, name TEXT NOT NULL,
                 exe_path TEXT NOT NULL UNIQUE, install_dir TEXT NOT NULL, publisher TEXT,
                 publisher_verified INTEGER NOT NULL DEFAULT 0, product_name TEXT,
                 version TEXT, icon_base64 TEXT, action TEXT NOT NULL,
                 download_kbps INTEGER, upload_kbps INTEGER, priority TEXT NOT NULL DEFAULT 'normal',
                 grouping_reason_json TEXT NOT NULL, parent_exe_id TEXT,
                 is_system_critical INTEGER NOT NULL DEFAULT 0,
                 is_windows_update_component INTEGER NOT NULL DEFAULT 0,
                 discovery_source TEXT NOT NULL, process_role TEXT NOT NULL DEFAULT 'application',
                 partial_guardrail_note TEXT, first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL
             );
             INSERT INTO app_families VALUES ('fam_pt', 'PowerToys', 'Microsoft Corporation', 1, 'c:\\program files\\powertoys', NULL, 'allow', 2048, NULL, 'high');
             INSERT INTO app_executables VALUES ('app_pt', 'fam_pt', 'PowerToys.exe', 'C:\\Program Files\\PowerToys\\PowerToys.exe', 'C:\\Program Files\\PowerToys', 'Microsoft Corporation', 1, 'PowerToys', NULL, NULL, 'allow', NULL, NULL, 'normal', '{\"kind\":\"root\"}', NULL, 0, 0, 'program_files', 'application', NULL, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
             INSERT INTO app_families VALUES ('fam_bs', 'build-script-build', NULL, 0, 'c:\\proj\\target-stage\\debug\\build', NULL, 'allow', NULL, NULL, 'normal');
             INSERT INTO app_executables VALUES ('app_bs', 'fam_bs', 'build-script-build.exe', 'E:\\Proj\\target-stage\\debug\\build\\build-script-build.exe', 'E:\\Proj\\target-stage\\debug\\build', NULL, 0, NULL, NULL, NULL, 'allow', NULL, NULL, 'normal', '{\"kind\":\"root\"}', NULL, 0, 0, 'running_process', 'application', NULL, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');",
        )
        .expect("seed v2 tables");

        let store = SqliteStore::from_db(db).expect("migrate v2 -> v3");
        assert!(store.take_v2_rescan_needed());
        assert!(store.list_families().expect("purged pre-v3 fragmented families").is_empty());

        let overrides = store.load_preserved_overrides().expect("preserved overrides");
        let pt = overrides
            .get(r"c:\program files\powertoys\powertoys.exe")
            .expect("PowerToys override preserved");
        assert_eq!(pt.0, RuleAction::Allow);
        assert_eq!(pt.1.download_kbps, Some(2048));
        assert_eq!(pt.1.priority, TrafficPriority::High);
        assert!(
            !overrides.contains_key(r"e:\proj\target-stage\debug\build\build-script-build.exe"),
            "transient build script must not be carried over"
        );

        let now = Utc::now();
        let fam_id = "fam_windows_system".to_string();
        let tool_path = r"C:\Windows\System32\calc_tool.exe";
        let tool_id = stable_app_id(tool_path);
        let fam = AppFamily {
            id: fam_id.clone(),
            name: "Windows System".into(),
            publisher: Some("Microsoft Windows".into()),
            publisher_verified: true,
            install_root: r"c:\windows\system32".into(),
            icon_base64: None,
            action: RuleAction::Block,
            speed_limit: SpeedLimitRule::default(),
            executables: vec![AppExecutable {
                id: tool_id.clone(),
                family_id: fam_id.clone(),
                name: "calc_tool.exe".into(),
                exe_path: tool_path.into(),
                install_dir: r"c:\windows\system32".into(),
                publisher: Some("Microsoft Windows".into()),
                publisher_verified: true,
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
            is_system_group: true,
        };
        store.upsert_family(&fam).expect("upsert system group");
        let loaded = store.get_family(&fam_id).expect("get").expect("present");
        assert!(loaded.is_system_group);
        assert!(!loaded.executables[0].network_capable);

        assert!(store.promote_executable_network_capable(&tool_id).expect("promote network_capable"));
        assert!(!store.promote_executable_network_capable(&tool_id).expect("idempotent promote"));
        // Subsequent scan with network_capable = false must keep promoted = true (MAX)
        store.upsert_family(&fam).expect("rescan upsert");
        let after = store.get_family(&fam_id).expect("get after").expect("present");
        assert!(after.executables[0].network_capable);
    }

    #[test]
    fn loads_persisted_app_usage_all_time_and_active_network_today() {
        let store = SqliteStore::open_in_memory().expect("open memory sqlite");
        let now = Utc::now();
        let today_start = now
            .date_naive()
            .and_hms_opt(0, 0, 0)
            .expect("midnight")
            .and_utc();
        let yesterday = today_start - chrono::Duration::days(1);

        let exe_path = r"C:\Apps\Browser\browser.exe";
        let fam_id = stable_family_id(Some("Demo"), &parent_folder(exe_path));
        let app_id = stable_app_id(exe_path);

        store
            .upsert_family(&AppFamily {
                id: fam_id.clone(),
                name: "Browser".into(),
                publisher: Some("Demo".into()),
                publisher_verified: true,
                install_root: parent_folder(exe_path),
                icon_base64: None,
                action: RuleAction::Allow,
                speed_limit: SpeedLimitRule::default(),
                executables: vec![AppExecutable {
                    id: app_id.clone(),
                    family_id: fam_id.clone(),
                    name: "browser.exe".into(),
                    exe_path: exe_path.into(),
                    install_dir: parent_folder(exe_path),
                    publisher: Some("Demo".into()),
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
            .expect("upsert browser family");

        // Yesterday on active wifi + Today on other wifi + Today on active wifi
        for (bucket_start, prof_id, ul, dl) in [
            (yesterday, "net_home", 100, 1000),
            (today_start, "net_office", 200, 2000),
            (today_start, "net_home", 300, 3000),
        ] {
            store
                .record_traffic_bucket(&TrafficHistoryBucket {
                    bucket_start,
                    granularity: HistoryGranularity::Daily,
                    app_id: Some(app_id.clone()),
                    network_profile_id: Some(prof_id.into()),
                    upload_bytes: ul,
                    download_bytes: dl,
                })
                .expect("record daily");
            // Minute bucket must NOT be summed alongside Daily (prevents double-counting)
            store
                .record_traffic_bucket(&TrafficHistoryBucket {
                    bucket_start,
                    granularity: HistoryGranularity::Minute,
                    app_id: Some(app_id.clone()),
                    network_profile_id: Some(prof_id.into()),
                    upload_bytes: ul,
                    download_bytes: dl,
                })
                .expect("record minute");
        }

        let loaded = store
            .load_persisted_app_usage(Some("net_home"), today_start)
            .expect("load persisted app usage");
        assert_eq!(loaded.len(), 1);
        let st = &loaded[0];
        assert_eq!(st.app_id, app_id);
        assert_eq!(st.exe_path, exe_path);
        assert_eq!(st.family_id, fam_id);
        assert_eq!(st.upload_bytes_total, 600);
        assert_eq!(st.download_bytes_total, 6000);
        assert_eq!(st.upload_bytes_active_network, 300);
        assert_eq!(st.download_bytes_active_network, 3000);
    }

    #[test]
    fn monthly_and_daily_quota_rollover_resets_cut_and_snooze_including_zero_delta_and_reads() {
        let store = SqliteStore::open_in_memory().expect("open memory sqlite");
        let dec_15 = chrono::DateTime::parse_from_rfc3339("2026-12-15T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let dec_16 = chrono::DateTime::parse_from_rfc3339("2026-12-16T00:05:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let jan_01 = chrono::DateTime::parse_from_rfc3339("2027-01-01T00:05:00Z")
            .unwrap()
            .with_timezone(&Utc);

        let monthly = NetworkProfile {
            id: "wifi_monthly".into(),
            name: "Monthly Plan".into(),
            is_default_unknown_policy: false,
            adapter_guid: Some("{aaaa-bbbb}".into()),
            ssid: Some("Metered".into()),
            adapter_kind: NetworkAdapterKind::Mobile,
            auto_switch_mode: None,
            ask_to_connect_enabled: true,
            update_block_enabled: false,
            quota_enabled: true,
            quota_period: QuotaPeriod::Monthly,
            quota_limit_bytes: 1_000,
            quota_action: QuotaAction::AutoCut,
            quota_cut_active: true,
            quota_continued_until: Some(dec_15 + chrono::Duration::hours(2)),
            bytes_used_today: 0,
            bytes_used_month: 0,
            last_connected_at: Some(dec_15),
        };
        store.upsert_network_profile(&monthly).expect("save monthly profile");
        let seeded = store
            .record_network_bytes("wifi_monthly", 1_500, dec_15)
            .expect("seed dec_15 bytes")
            .expect("profile exists");
        assert_eq!(seeded.bytes_used_today, 1_500);
        assert_eq!(seeded.bytes_used_month, 1_500);
        assert!(seeded.quota_cut_active);

        // Next day in the same month: daily counter resets, monthly counter & cut stay active.
        let next_day = store
            .record_network_bytes("wifi_monthly", 0, dec_16)
            .expect("zero delta next day")
            .expect("profile exists");
        assert_eq!(next_day.bytes_used_today, 0);
        assert_eq!(next_day.bytes_used_month, 1_500);
        assert!(next_day.quota_cut_active);
        assert!(next_day.quota_continued_until.is_some());

        // Read-time rollover into the next month clears monthly counter, quota_cut_active, and snooze.
        let next_month_read = store
            .get_network_profile_at("wifi_monthly", jan_01)
            .expect("read rollover")
            .expect("profile exists");
        assert_eq!(next_month_read.bytes_used_today, 0);
        assert_eq!(next_month_read.bytes_used_month, 0);
        assert!(!next_month_read.quota_cut_active);
        assert_eq!(next_month_read.quota_continued_until, None);

        // Re-seed monthly cut and verify zero-delta record_network_bytes resets on month rollover too.
        let mut recut = next_month_read.clone();
        recut.quota_cut_active = true;
        recut.quota_continued_until = Some(jan_01 + chrono::Duration::hours(1));
        store.upsert_network_profile(&recut).expect("recut");
        let _ = store.record_network_bytes("wifi_monthly", 2_000, jan_01).unwrap();
        let feb_01 = chrono::DateTime::parse_from_rfc3339("2027-02-01T00:01:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let rolled = store
            .record_network_bytes("wifi_monthly", 0, feb_01)
            .expect("zero delta month rollover")
            .expect("profile exists");
        assert_eq!(rolled.bytes_used_today, 0);
        assert_eq!(rolled.bytes_used_month, 0);
        assert!(!rolled.quota_cut_active);
        assert_eq!(rolled.quota_continued_until, None);
    }

    #[test]
    fn upsert_network_profile_preserves_live_counters_and_allows_explicit_cut_clear() {
        let store = SqliteStore::open_in_memory().expect("open memory sqlite");
        let now = Utc::now();
        let profile = NetworkProfile {
            id: "wifi_edit".into(),
            name: "Office".into(),
            is_default_unknown_policy: false,
            adapter_guid: None,
            ssid: Some("OfficeNet".into()),
            adapter_kind: NetworkAdapterKind::Wifi,
            auto_switch_mode: None,
            ask_to_connect_enabled: true,
            update_block_enabled: false,
            quota_enabled: true,
            quota_period: QuotaPeriod::Daily,
            quota_limit_bytes: 10_000,
            quota_action: QuotaAction::AskCutContinue,
            quota_cut_active: false,
            quota_continued_until: None,
            bytes_used_today: 0,
            bytes_used_month: 0,
            last_connected_at: Some(now),
        };
        store.upsert_network_profile(&profile).expect("insert profile");
        store
            .record_network_bytes("wifi_edit", 4_200, now)
            .expect("add live bytes");

        // Stale UI edit with lower byte counts must NOT clobber live counters.
        let mut stale_edit = profile.clone();
        stale_edit.name = "Office Renamed".into();
        stale_edit.bytes_used_today = 500;
        stale_edit.bytes_used_month = 500;
        stale_edit.quota_cut_active = true;
        store.upsert_network_profile(&stale_edit).expect("stale edit");

        let after_edit = store
            .get_network_profile("wifi_edit")
            .expect("get after edit")
            .expect("exists");
        assert_eq!(after_edit.name, "Office Renamed");
        assert_eq!(after_edit.bytes_used_today, 4_200);
        assert_eq!(after_edit.bytes_used_month, 4_200);
        assert!(after_edit.quota_cut_active);

        // Explicit Continue/Reset clearing quota_cut_active true -> false is respected.
        let mut cleared = after_edit.clone();
        cleared.quota_cut_active = false;
        store.upsert_network_profile(&cleared).expect("clear cut");
        let after_clear = store
            .get_network_profile("wifi_edit")
            .expect("get after clear")
            .expect("exists");
        assert!(!after_clear.quota_cut_active);
        assert_eq!(after_clear.bytes_used_today, 4_200);
    }

    #[test]
    fn prune_traffic_history_returns_actual_deleted_row_count() {
        let store = SqliteStore::open_in_memory().expect("open memory sqlite");
        let now = Utc::now();
        let old_ts = now - chrono::Duration::days(10);

        // Insert 3 rows sharing the exact same expired bucket_start + 1 fresh row.
        for (ts, app, net) in [
            (old_ts, "app_1", "wifi_1"),
            (old_ts, "app_2", "wifi_1"),
            (old_ts, "app_1", "wifi_2"),
            (now, "app_1", "wifi_1"),
        ] {
            store
                .record_traffic_bucket(&TrafficHistoryBucket {
                    bucket_start: ts,
                    granularity: HistoryGranularity::Minute,
                    app_id: Some(app.into()),
                    network_profile_id: Some(net.into()),
                    upload_bytes: 10,
                    download_bytes: 20,
                })
                .expect("record bucket");
        }

        let deleted = store
            .prune_traffic_history(HistoryGranularity::Minute, now - chrono::Duration::days(7))
            .expect("prune minute history");
        assert_eq!(deleted, 3);
        let remaining = store
            .query_traffic_history(None, None, HistoryGranularity::Minute, 20)
            .expect("remaining buckets");
        assert_eq!(remaining.len(), 1);
    }

    #[test]
    fn prune_activity_logs_keeps_only_latest_n_rows() {
        let store = SqliteStore::open_in_memory().expect("open memory sqlite");
        let now = Utc::now();
        for i in 1..=5 {
            store
                .append_activity(&ActivityLogEntry {
                    id: 0,
                    timestamp: now,
                    event_kind: ActivityEventKind::NewAppInstalled,
                    app_id: Some(format!("app_{i}")),
                    app_name: Some(format!("app_{i}.exe")),
                    exe_path: None,
                    network_profile_id: None,
                    remote_addr: None,
                    remote_port: None,
                    protocol: None,
                    details: format!("entry {i}"),
                })
                .expect("append log");
        }

        let pruned = store.prune_activity_logs(2).expect("prune to latest 2");
        assert_eq!(pruned, 3);
        let kept = store.list_activities(10, 0, None).expect("list kept");
        assert_eq!(kept.len(), 2);
        assert_eq!(kept[0].details, "entry 5");
        assert_eq!(kept[1].details, "entry 4");

        let pruned_all = store.prune_activity_logs(0).expect("prune all");
        assert_eq!(pruned_all, 2);
        assert!(store.list_activities(10, 0, None).unwrap().is_empty());
    }

    #[test]
    fn load_icons_by_ids_fetches_families_and_executables_in_batches() {
        let store = SqliteStore::open_in_memory().expect("open memory sqlite");
        let now = Utc::now();
        let exe_with_icon = AppExecutable {
            id: "app_with_icon".into(),
            family_id: "fam_icon".into(),
            name: "iconed.exe".into(),
            exe_path: r"C:\Apps\Icon\iconed.exe".into(),
            install_dir: r"c:\apps\icon".into(),
            publisher: None,
            publisher_verified: false,
            product_name: None,
            version: None,
            icon_base64: Some("data:image/png;base64,EXE_ICON".into()),
            action: RuleAction::Allow,
            speed_limit: SpeedLimitRule::default(),
            grouping_reason: AppGroupingReason::Root,
            parent_exe_id: None,
            active_pids: vec![],
            is_running: false,
            is_system_critical: false,
            is_windows_update_component: false,
            discovery_source: DiscoverySource::ProgramFiles,
            process_role: ProcessRole::Application,
            partial_guardrail_note: None,
            network_capable: true,
            first_seen_at: now,
            last_seen_at: now,
        };
        let exe_empty_icon = AppExecutable {
            id: "app_empty_icon".into(),
            exe_path: r"C:\Apps\Icon\empty.exe".into(),
            icon_base64: Some(String::new()),
            ..exe_with_icon.clone()
        };
        let fam = AppFamily {
            id: "fam_icon".into(),
            name: "Icon Family".into(),
            publisher: None,
            publisher_verified: false,
            install_root: r"c:\apps\icon".into(),
            icon_base64: Some("data:image/png;base64,FAM_ICON".into()),
            action: RuleAction::Allow,
            speed_limit: SpeedLimitRule::default(),
            executables: vec![exe_with_icon, exe_empty_icon],
            scoped_runtimes: vec![],
            is_system_group: false,
        };
        store.upsert_family(&fam).expect("upsert family");

        // Request >200 IDs to exercise batching + deduplication + skipping empty/missing icons.
        let mut req_ids: Vec<String> = (0..220).map(|i| format!("missing_{i}")).collect();
        req_ids.push("fam_icon".into());
        req_ids.push("app_with_icon".into());
        req_ids.push("app_with_icon".into());
        req_ids.push("app_empty_icon".into());

        let icons = store.load_icons_by_ids(&req_ids).expect("load icons");
        assert_eq!(icons.len(), 2);
        assert!(icons.contains(&("fam_icon".into(), "data:image/png;base64,FAM_ICON".into())));
        assert!(icons.contains(&("app_with_icon".into(), "data:image/png;base64,EXE_ICON".into())));
    }

    #[test]
    fn loads_profile_period_totals_and_groups_list_families() {
        let store = SqliteStore::open_in_memory().expect("open memory sqlite");
        let month_start = chrono::DateTime::parse_from_rfc3339("2026-12-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let mid_month = chrono::DateTime::parse_from_rfc3339("2026-12-10T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let today_start = chrono::DateTime::parse_from_rfc3339("2026-12-20T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let prev_month = chrono::DateTime::parse_from_rfc3339("2026-11-30T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);

        for (ts, gran, app, ul, dl) in [
            (prev_month, HistoryGranularity::Daily, "app_a", 999, 9999),
            (mid_month, HistoryGranularity::Daily, "app_a", 100, 200),
            (today_start, HistoryGranularity::Daily, "app_b", 50, 75),
            (today_start, HistoryGranularity::Minute, "app_b", 50, 75),
        ] {
            store
                .record_traffic_bucket(&TrafficHistoryBucket {
                    bucket_start: ts,
                    granularity: gran,
                    app_id: Some(app.into()),
                    network_profile_id: Some("wifi_1".into()),
                    upload_bytes: ul,
                    download_bytes: dl,
                })
                .expect("record bucket");
        }

        let (today_dl, today_ul, month_dl, month_ul) = store
            .load_profile_period_totals(today_start, month_start)
            .expect("load period totals");
        assert_eq!((today_dl, today_ul, month_dl, month_ul), (75, 50, 275, 150));

        // Verify list_families single-query grouping across multiple families
        let now = Utc::now();
        for idx in 0..2 {
            let fam_id = format!("fam_{idx}");
            let exe_id = format!("exe_{idx}");
            store
                .upsert_family(&AppFamily {
                    id: fam_id.clone(),
                    name: format!("Family {idx}"),
                    publisher: None,
                    publisher_verified: false,
                    install_root: format!(r"c:\apps\f{idx}"),
                    icon_base64: None,
                    action: RuleAction::Allow,
                    speed_limit: SpeedLimitRule::default(),
                    executables: vec![AppExecutable {
                        id: exe_id,
                        family_id: fam_id,
                        name: format!("f{idx}.exe"),
                        exe_path: format!(r"C:\Apps\F{idx}\f{idx}.exe"),
                        install_dir: format!(r"c:\apps\f{idx}"),
                        publisher: None,
                        publisher_verified: false,
                        product_name: None,
                        version: None,
                        icon_base64: None,
                        action: RuleAction::Allow,
                        speed_limit: SpeedLimitRule::default(),
                        grouping_reason: AppGroupingReason::Root,
                        parent_exe_id: None,
                        active_pids: vec![],
                        is_running: false,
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
                .expect("upsert family");
        }
        let families = store.list_families().expect("list families");
        assert_eq!(families.len(), 2);
        assert_eq!(families[0].executables.len(), 1);
        assert_eq!(families[1].executables.len(), 1);
    }

    #[test]
    fn v4_migration_preserves_user_rules_and_normalizes_preserved_override_paths() {
        let db = crate::sqlite::SqliteDb::open_in_memory().expect("open raw sqlite");
        db.execute_batch(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
             INSERT INTO schema_migrations VALUES (1, datetime('now'));
             INSERT INTO schema_migrations VALUES (2, datetime('now'));
             INSERT INTO schema_migrations VALUES (3, datetime('now'));
             CREATE TABLE app_families (
                 id TEXT PRIMARY KEY, name TEXT NOT NULL, publisher TEXT,
                 publisher_verified INTEGER NOT NULL DEFAULT 0, install_root TEXT NOT NULL,
                 icon_base64 TEXT, action TEXT NOT NULL, download_kbps INTEGER,
                 upload_kbps INTEGER, priority TEXT NOT NULL DEFAULT 'normal',
                 is_system_group INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE app_executables (
                 id TEXT PRIMARY KEY, family_id TEXT NOT NULL, name TEXT NOT NULL,
                 exe_path TEXT NOT NULL UNIQUE, install_dir TEXT NOT NULL, publisher TEXT,
                 publisher_verified INTEGER NOT NULL DEFAULT 0, product_name TEXT,
                 version TEXT, icon_base64 TEXT, action TEXT NOT NULL,
                 download_kbps INTEGER, upload_kbps INTEGER, priority TEXT NOT NULL DEFAULT 'normal',
                 grouping_reason_json TEXT NOT NULL, parent_exe_id TEXT,
                 is_system_critical INTEGER NOT NULL DEFAULT 0,
                 is_windows_update_component INTEGER NOT NULL DEFAULT 0,
                 discovery_source TEXT NOT NULL, process_role TEXT NOT NULL DEFAULT 'application',
                 partial_guardrail_note TEXT, network_capable INTEGER NOT NULL DEFAULT 1,
                 first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL
             );
             CREATE TABLE preserved_rule_overrides (
                 exe_path TEXT PRIMARY KEY, action TEXT NOT NULL,
                 download_kbps INTEGER, upload_kbps INTEGER, priority TEXT NOT NULL DEFAULT 'normal'
             );
             INSERT INTO app_families VALUES ('fam_keep', 'KeepMe', 'Corp', 1, 'c:\\apps\\keep', NULL, 'allow', NULL, NULL, 'normal', 0);
             INSERT INTO app_executables VALUES ('app_keep', 'fam_keep', 'keep.exe', 'C:\\Apps\\Keep\\keep.exe', 'c:\\apps\\keep', 'Corp', 1, NULL, NULL, NULL, 'allow', NULL, NULL, 'normal', '{\"kind\":\"root\"}', NULL, 0, 0, 'program_files', 'application', NULL, 1, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
             INSERT INTO preserved_rule_overrides VALUES ('  \"\\\\?\\C:/Apps/Old/Old.exe\"  ', 'allow', 256, NULL, 'high');",
        )
        .expect("seed v3 db");

        let store = SqliteStore::from_db(db).expect("migrate v3 -> v4");
        assert!(!store.take_v2_rescan_needed());
        // Must NOT wipe user rules!
        let fams = store.list_families().expect("list preserved families");
        assert_eq!(fams.len(), 1);
        assert_eq!(fams[0].id, "fam_keep");

        // Legacy unnormalized override key is normalized cleanly and deletable via normalized lookup.
        let overrides = store.load_preserved_overrides().expect("load overrides");
        assert!(overrides.contains_key(r"c:\apps\old\old.exe"));
        store
            .delete_preserved_overrides(&[r"C:\Apps\Old\Old.exe".into()])
            .expect("delete normalized override");
        assert!(store.load_preserved_overrides().unwrap().is_empty());
    }
}
