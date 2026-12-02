pub mod app_discovery;
pub mod etw_traffic;
pub mod network_profiles;
pub mod speed_limiter;
pub mod update_blocker;
pub mod wfp;
pub mod win_utils;

pub use app_discovery::{
    DiscoveredCandidate, WindowsAppDiscovery, canonical_install_root, classify_process_role,
    compute_scoped_runtimes_for_families, group_executables_into_families,
    is_os_infrastructure_exe, is_shared_runtime_exe, snapshot_running_processes,
};
pub use etw_traffic::{OutboundAttemptEvent, SystemTrafficMonitor};
pub use network_profiles::{
    AdapterCounters, adapter_priority_score, enumerate_adapters, is_virtual_adapter,
    pick_primary_adapter, resolve_profile_for_adapter,
};
pub use speed_limiter::{TokenBucket, WinDivertSpeedLimiter};
pub use update_blocker::WindowsUpdateBlocker;
pub use wfp::{WfpFirewallEngine, build_policy_plan};
pub use win_utils::is_process_elevated;
