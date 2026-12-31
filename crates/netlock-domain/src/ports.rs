use chrono::{DateTime, Utc};

use crate::error::DomainResult;
use crate::models::{
    ActiveNetworkInfo, ActivityEventKind, ActivityLogEntry, AppFamily, AppSettings,
    AppTrafficStats, CustomRule, EngineStatus, FirewallMode, HistoryGranularity, NetworkProfile,
    TelemetryCategoryState, TrafficHistoryBucket, UsageSummaryPayload, WindowsUpdateBlockReport,
    WuServiceSnapshot,
};

/// Persistence abstraction for AppFamily trees and executable rules.
pub trait RuleRepository: Send + Sync {
    fn list_families(&self) -> DomainResult<Vec<AppFamily>>;
    fn get_family(&self, family_id: &str) -> DomainResult<Option<AppFamily>>;
    fn upsert_family(&self, family: &AppFamily) -> DomainResult<()>;
    fn upsert_families(&self, families: &[AppFamily]) -> DomainResult<()>;
    fn clear_non_pinned_rules(&self) -> DomainResult<()>;

    fn load_icons_by_ids(&self, _ids: &[String]) -> DomainResult<Vec<(String, String)>> {
        Ok(Vec::new())
    }
}

/// Persistence abstraction for network profiles, traffic history, and activity logs.
pub trait TrafficRepository: Send + Sync {
    fn list_network_profiles(&self) -> DomainResult<Vec<NetworkProfile>>;
    fn get_network_profile(&self, profile_id: &str) -> DomainResult<Option<NetworkProfile>>;
    fn upsert_network_profile(&self, profile: &NetworkProfile) -> DomainResult<()>;
    fn delete_network_profile(&self, profile_id: &str) -> DomainResult<()>;

    fn record_traffic_bucket(&self, bucket: &TrafficHistoryBucket) -> DomainResult<()>;
    fn query_traffic_history(
        &self,
        app_id: Option<&str>,
        network_profile_id: Option<&str>,
        granularity: HistoryGranularity,
        limit: usize,
    ) -> DomainResult<Vec<TrafficHistoryBucket>>;

    fn query_usage_summary(
        &self,
        start_time: DateTime<Utc>,
        end_time: DateTime<Utc>,
        network_profile_id: Option<&str>,
        app_id: Option<&str>,
    ) -> DomainResult<UsageSummaryPayload>;

    fn load_persisted_app_usage(
        &self,
        _active_network_profile_id: Option<&str>,
        _today_start_utc: DateTime<Utc>,
    ) -> DomainResult<Vec<AppTrafficStats>> {
        Ok(Vec::new())
    }

    fn prune_traffic_history(
        &self,
        granularity: HistoryGranularity,
        older_than: DateTime<Utc>,
    ) -> DomainResult<usize>;

    fn append_activity(&self, entry: &ActivityLogEntry) -> DomainResult<i64>;
    fn list_activities(
        &self,
        limit: usize,
        offset: usize,
        kind: Option<ActivityEventKind>,
    ) -> DomainResult<Vec<ActivityLogEntry>>;
    fn clear_activities(&self) -> DomainResult<()>;

    fn prune_activity_logs(&self, _keep_latest: usize) -> DomainResult<usize> {
        Ok(0)
    }
}

/// Persistence abstraction for global UI/engine settings.
pub trait SettingsRepository: Send + Sync {
    fn load_settings(&self) -> DomainResult<AppSettings>;
    fn save_settings(&self, settings: &AppSettings) -> DomainResult<()>;
}

/// Persistence abstraction for atomic Windows Update service state snapshots.
pub trait UpdateSnapshotRepository: Send + Sync {
    fn save_wu_snapshots(&self, snapshots: &[WuServiceSnapshot]) -> DomainResult<()>;
    fn load_wu_snapshots(&self) -> DomainResult<Vec<WuServiceSnapshot>>;
    fn mark_wu_snapshots_restored(&self) -> DomainResult<()>;
}

/// OS firewall enforcement abstraction (WFP implementation lives in `netlock-engine`).
pub trait FirewallEngine: Send + Sync {
    #[allow(clippy::too_many_arguments)]
    fn apply_policy(
        &self,
        mode: FirewallMode,
        warp_dns_guard_enabled: bool,
        update_block_enabled: bool,
        quota_cut_active: bool,
        families: &[AppFamily],
        session_allow_exes: &[String],
        scoped_allow_exes: &[String],
    ) -> DomainResult<usize>;

    fn remove_all_filters(&self) -> DomainResult<()>;
    fn status(&self) -> EngineStatus;

    fn set_custom_rules(&self, _rules: Vec<CustomRule>) {}
    fn set_telemetry_blocklist(
        &self,
        _enabled: bool,
        _categories: std::collections::BTreeMap<String, TelemetryCategoryState>,
    ) {
    }
}

/// Real-time traffic statistics provider abstraction.
pub trait TrafficMonitor: Send + Sync {
    fn snapshot_apps(&self) -> Vec<AppTrafficStats>;
    fn snapshot_networks(&self) -> Vec<ActiveNetworkInfo>;
    fn is_etw_active(&self) -> bool;
    fn update_profiles(&self, _profiles: Vec<NetworkProfile>) {}
    fn sync_known_families(&self, _families: &[AppFamily]) {}
    fn seed_persisted_usage(&self, _seeded: &[AppTrafficStats]) {}
    fn sync_enforcement_state(
        &self,
        _mode: FirewallMode,
        _blocked_app_ids: std::collections::HashSet<String>,
        _active_scoped_runtime_exes: std::collections::HashSet<String>,
    ) {}
}

/// Packet rate shaping abstraction (WinDivert token bucket implementation lives in `netlock-engine`).
pub trait SpeedLimiter: Send + Sync {
    fn update_rules(&self, families: &[AppFamily]) -> DomainResult<()>;
    fn clear_rules(&self) -> DomainResult<()>;
}

/// Installed and running application discovery abstraction.
pub trait AppDiscovery: Send + Sync {
    fn scan(&self, include_icons: bool) -> DomainResult<Vec<AppFamily>>;

    /// Fast scan returning running executables missing from `known_exe_ids` (used for live auto-discovery).
    fn scan_running_missing(
        &self,
        _known_exe_ids: &std::collections::HashSet<String>,
        _include_icons: bool,
    ) -> DomainResult<Vec<AppFamily>> {
        Ok(Vec::new())
    }
}

/// Reversible Windows Update blocker abstraction.
pub trait UpdateBlocker: Send + Sync {
    fn enable_update_block(
        &self,
        snapshot_repo: &dyn UpdateSnapshotRepository,
    ) -> DomainResult<WindowsUpdateBlockReport>;

    fn restore_update_services(
        &self,
        snapshot_repo: &dyn UpdateSnapshotRepository,
    ) -> DomainResult<WindowsUpdateBlockReport>;
}
