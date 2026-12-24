use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Default unknown network profile identifier.
pub const DEFAULT_UNKNOWN_NETWORK_PROFILE_ID: &str = "__default_unknown__";

/// Global firewall enforcement mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FirewallMode {
    /// Default ON: block all non-whitelisted outbound/inbound app traffic except Core Guardrails.
    #[default]
    WhitelistGuard,
    /// Observe traffic, log connections, and prompt without blocking unknown apps.
    MonitorOnly,
    /// Suspend firewall blocking (إيقاف الحظر) and atomically restore Windows Update services.
    Paused,
}

/// Rule enforcement decision for an AppFamily or AppExecutable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Allow,
    #[default]
    Block,
    /// Inherit decision from parent executable or parent AppFamily.
    Inherit,
}

/// Priority level for speed shaping queues.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TrafficPriority {
    High,
    #[default]
    Normal,
    Low,
}

/// Per-app bandwidth shaping rule (values in KB/s; `None` or `Some(0)` means unlimited).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SpeedLimitRule {
    pub download_kbps: Option<u64>,
    pub upload_kbps: Option<u64>,
    #[serde(default)]
    pub priority: TrafficPriority,
}

impl SpeedLimitRule {
    pub fn is_active(&self) -> bool {
        self.download_kbps.unwrap_or(0) > 0 || self.upload_kbps.unwrap_or(0) > 0
    }

    pub fn effective_download_bps(&self) -> Option<u64> {
        self.download_kbps.filter(|&v| v > 0).map(|kb| kb.saturating_mul(1024))
    }

    pub fn effective_upload_bps(&self) -> Option<u64> {
        self.upload_kbps.filter(|&v| v > 0).map(|kb| kb.saturating_mul(1024))
    }
}

/// Explains why an executable belongs to its AppFamily tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AppGroupingReason {
    #[default]
    Root,
    ChildProcess {
        parent_pid: u32,
        child_pid: u32,
    },
    SameInstallFolder,
    SamePublisher,
    SameFolderAndPublisher,
}

/// Where an executable was discovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DiscoverySource {
    #[default]
    RunningProcess,
    StartMenu,
    ProgramFiles,
    RegistryUninstall,
    WindowsService,
    Manual,
}

/// Architectural role of an executable used to separate OS hosts, shared runtimes, services, and user apps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProcessRole {
    #[default]
    Application,
    Helper,
    SharedRuntime,
    OsInfrastructure,
    Service,
}

/// Ephemeral link associating a live shared runtime process (`node.exe`, `cmd.exe`, etc.) with a parent `AppFamily`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedRuntimeUsage {
    pub runtime_exe_id: String,
    pub runtime_family_id: String,
    pub name: String,
    pub exe_path: String,
    pub active_pids: Vec<u32>,
    pub parent_pids: Vec<u32>,
    pub standalone_action: RuleAction,
    pub inherited_from_parent: bool,
    pub pid_conflict_with_blocked_parent: bool,
}

fn default_true() -> bool {
    true
}

/// Individual executable node inside an AppFamily tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppExecutable {
    pub id: String,
    pub family_id: String,
    pub name: String,
    pub exe_path: String,
    pub install_dir: String,
    pub publisher: Option<String>,
    pub publisher_verified: bool,
    pub product_name: Option<String>,
    pub version: Option<String>,
    pub icon_base64: Option<String>,
    pub action: RuleAction,
    pub speed_limit: SpeedLimitRule,
    pub grouping_reason: AppGroupingReason,
    pub parent_exe_id: Option<String>,
    #[serde(default)]
    pub active_pids: Vec<u32>,
    pub is_running: bool,
    pub is_system_critical: bool,
    pub is_windows_update_component: bool,
    pub discovery_source: DiscoverySource,
    #[serde(default)]
    pub process_role: ProcessRole,
    #[serde(default)]
    pub partial_guardrail_note: Option<String>,
    #[serde(default = "default_true")]
    pub network_capable: bool,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
}

/// Group of related executables sharing install folder, Authenticode publisher, or parent-child process lineage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppFamily {
    pub id: String,
    pub name: String,
    pub publisher: Option<String>,
    pub publisher_verified: bool,
    pub install_root: String,
    pub icon_base64: Option<String>,
    /// Family root decision (`Allow` or `Block`; never `Inherit`).
    pub action: RuleAction,
    pub speed_limit: SpeedLimitRule,
    pub executables: Vec<AppExecutable>,
    #[serde(default)]
    pub scoped_runtimes: Vec<ScopedRuntimeUsage>,
    #[serde(default)]
    pub is_system_group: bool,
}

impl AppFamily {
    /// Resolves the effective rule for `exe_id` by walking any `parent_exe_id` chain
    /// up to the family root whenever an executable is set to `RuleAction::Inherit`.
    pub fn effective_action_for(&self, exe_id: &str) -> RuleAction {
        let mut cursor = self.executables.iter().find(|e| e.id == exe_id);
        let mut depth = 0usize;
        while let Some(exe) = cursor {
            match exe.action {
                RuleAction::Allow => return RuleAction::Allow,
                RuleAction::Block => return RuleAction::Block,
                RuleAction::Inherit => {
                    if depth >= self.executables.len() {
                        break;
                    }
                    depth += 1;
                    cursor = exe
                        .parent_exe_id
                        .as_deref()
                        .and_then(|pid| self.executables.iter().find(|e| e.id == pid));
                }
            }
        }
        match self.action {
            RuleAction::Allow => RuleAction::Allow,
            RuleAction::Block | RuleAction::Inherit => RuleAction::Block,
        }
    }

    /// Resolves effective speed limit for `exe_id`, falling back to family limit if unset.
    pub fn effective_speed_limit_for(&self, exe_id: &str) -> SpeedLimitRule {
        if let Some(exe) = self.executables.iter().find(|e| e.id == exe_id) {
            if exe.speed_limit.is_active() {
                return exe.speed_limit.clone();
            }
        }
        self.speed_limit.clone()
    }
}

/// Categories of built-in safety allowlists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardrailCategory {
    Loopback,
    Dhcp,
    DnsClient,
    Rdp,
    CloudflareWarp,
    EncryptedDns,
    NetLockInternal,
}

/// Built-in safety guardrail preventing self-lockout or VPN/WARP/DNS breakage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreGuardrail {
    pub id: String,
    pub name: String,
    pub name_ar: String,
    pub category: GuardrailCategory,
    pub description: String,
    pub description_ar: String,
    pub immutable: bool,
    pub executables: Vec<String>,
    pub ports: Vec<u16>,
    pub active: bool,
}

impl CoreGuardrail {
    /// Returns the baseline Core Guardrails protecting critical OS networking, WARP, and encrypted DNS.
    pub fn baseline(warp_dns_guard_enabled: bool) -> Vec<Self> {
        vec![
            Self {
                id: "guard_loopback".into(),
                name: "Loopback (127.0.0.1 / ::1)".into(),
                name_ar: "الاتصال المحلي (Loopback)".into(),
                category: GuardrailCategory::Loopback,
                description: "Always permits localhost IPC and local loopback sockets so desktop apps and Tauri never break.".into(),
                description_ar: "يسمح دائماً باتصالات الشبكة المحلية لضمان عمل التطبيقات والواجهة دون انقطاع.".into(),
                immutable: true,
                executables: vec![],
                ports: vec![],
                active: true,
            },
            Self {
                id: "guard_dhcp".into(),
                name: "Windows DHCP Client".into(),
                name_ar: "عميل DHCP لنظام ويندوز".into(),
                category: GuardrailCategory::Dhcp,
                description: "Permits DHCP lease renewal on UDP ports 67/68 and 546/547 via svchost.exe.".into(),
                description_ar: "يسمح بتجديد عنوان IP تلقائياً عبر منافذ DHCP الأساسية.".into(),
                immutable: true,
                executables: vec![r"C:\Windows\System32\svchost.exe".into()],
                ports: vec![67, 68, 546, 547],
                active: true,
            },
            Self {
                id: "guard_dns_client".into(),
                name: "Windows DNS Client (Dnscache)".into(),
                name_ar: "عميل DNS الأساسي".into(),
                category: GuardrailCategory::DnsClient,
                description: "Permits system DNS resolution (UDP/TCP 53) via Windows DNS Client service.".into(),
                description_ar: "يسمح بحل أسماء النطاقات عبر خدمة DNS الأساسية في النظام.".into(),
                immutable: true,
                executables: vec![r"C:\Windows\System32\svchost.exe".into()],
                ports: vec![53],
                active: true,
            },
            Self {
                id: "guard_rdp".into(),
                name: "Remote Desktop Safety (RDP)".into(),
                name_ar: "حماية سطح المكتب البعيد (RDP)".into(),
                category: GuardrailCategory::Rdp,
                description: "Protects port 3389 remote administration sessions from accidental firewall lockout.".into(),
                description_ar: "يحمي جلسات سطح المكتب البعيد على المنفذ 3389 من الانقطاع المفاجئ.".into(),
                immutable: true,
                executables: vec![r"C:\Windows\System32\svchost.exe".into()],
                ports: vec![3389],
                active: true,
            },
            Self {
                id: "guard_cloudflare_warp".into(),
                name: "Cloudflare WARP Tunnel".into(),
                name_ar: "نفق Cloudflare WARP".into(),
                category: GuardrailCategory::CloudflareWarp,
                description: "Permits warp-svc.exe & Cloudflare WARP tunnel transport (UDP 2408/500/1701/4500/443) while WFP still blocks non-whitelisted apps pre-tunnel.".into(),
                description_ar: "يسمح بخدمة Cloudflare WARP ونقل النفق (UDP 2408/500/1701/4500/443) مع بقاء حظر التطبيقات غير المصرح بها فعالاً قبل التغليف.".into(),
                immutable: false,
                executables: vec![
                    r"C:\Program Files\Cloudflare\Cloudflare WARP\warp-svc.exe".into(),
                    r"C:\Program Files\Cloudflare\Cloudflare WARP\Cloudflare WARP.exe".into(),
                ],
                ports: vec![2408, 500, 1701, 4500, 443],
                active: warp_dns_guard_enabled,
            },
            Self {
                id: "guard_encrypted_dns".into(),
                name: "Encrypted DNS (DoH / DoT / DNSCrypt)".into(),
                name_ar: "نظام DNS المشفر (DoH / DoT / DNSCrypt)".into(),
                category: GuardrailCategory::EncryptedDns,
                description: "Permits DNS-over-HTTPS (443, known resolver IPs only), DNS-over-TLS (853), and DNSCrypt (5443) via svchost.exe/warp-svc.exe for system DNS privacy.".into(),
                description_ar: "يسمح ببروتوكولات DNS المشفرة (DoH 443 لعناوين المحللات المعروفة، DoT 853، DNSCrypt 5443) لحماية استعلامات الأسماء من الانقطاع.".into(),
                immutable: false,
                executables: vec![
                    r"C:\Windows\System32\svchost.exe".into(),
                    r"C:\Program Files\Cloudflare\Cloudflare WARP\warp-svc.exe".into(),
                ],
                ports: vec![443, 853, 5443],
                active: warp_dns_guard_enabled,
            },
            Self {
                id: "guard_netlock_self".into(),
                name: "NetLock Service & UI".into(),
                name_ar: "خدمة وواجهة NetLock".into(),
                category: GuardrailCategory::NetLockInternal,
                description: "Always permits NetLock background service and IPC channels.".into(),
                description_ar: "يضمن استمرار عمل خدمة NetLock والاتصال الداخلي.".into(),
                immutable: true,
                executables: vec![],
                ports: vec![],
                active: true,
            },
        ]
    }
}

/// Network interface classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum NetworkAdapterKind {
    Wifi,
    Ethernet,
    Vpn,
    Mobile,
    Loopback,
    #[default]
    Other,
}

/// Data quota accounting period.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum QuotaPeriod {
    #[default]
    Daily,
    Monthly,
}

/// Action taken when a NetworkProfile's data quota is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum QuotaAction {
    /// Emit interactive Cut/Continue prompt (قطع / إكمال).
    #[default]
    AskCutContinue,
    /// Immediately cut non-guardrail network traffic on threshold breach.
    AutoCut,
}

/// Policy for either the default unknown-network template or a specific known network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkProfile {
    pub id: String,
    pub name: String,
    pub is_default_unknown_policy: bool,
    pub adapter_guid: Option<String>,
    pub ssid: Option<String>,
    pub adapter_kind: NetworkAdapterKind,
    pub auto_switch_mode: Option<FirewallMode>,
    pub ask_to_connect_enabled: bool,
    pub update_block_enabled: bool,
    pub quota_enabled: bool,
    pub quota_period: QuotaPeriod,
    pub quota_limit_bytes: u64,
    pub quota_action: QuotaAction,
    pub quota_cut_active: bool,
    pub quota_continued_until: Option<DateTime<Utc>>,
    pub bytes_used_today: u64,
    pub bytes_used_month: u64,
    pub last_connected_at: Option<DateTime<Utc>>,
}

impl NetworkProfile {
    /// Creates the default policy applied automatically to any new or unknown network.
    pub fn default_unknown_policy() -> Self {
        Self {
            id: DEFAULT_UNKNOWN_NETWORK_PROFILE_ID.to_string(),
            name: "Default Policy (New / Unknown Networks)".to_string(),
            is_default_unknown_policy: true,
            adapter_guid: None,
            ssid: None,
            adapter_kind: NetworkAdapterKind::Other,
            auto_switch_mode: Some(FirewallMode::WhitelistGuard),
            ask_to_connect_enabled: true,
            update_block_enabled: false,
            quota_enabled: false,
            quota_period: QuotaPeriod::Daily,
            quota_limit_bytes: 5 * 1024 * 1024 * 1024, // 5 GiB default threshold when enabled
            quota_action: QuotaAction::AskCutContinue,
            quota_cut_active: false,
            quota_continued_until: None,
            bytes_used_today: 0,
            bytes_used_month: 0,
            last_connected_at: None,
        }
    }

    /// Returns bytes consumed in the active quota window (`Daily` or `Monthly`).
    pub fn active_period_used_bytes(&self) -> u64 {
        match self.quota_period {
            QuotaPeriod::Daily => self.bytes_used_today,
            QuotaPeriod::Monthly => self.bytes_used_month,
        }
    }

    /// Checks whether the quota threshold is currently exceeded and not temporarily snoozed via Continue.
    pub fn should_trigger_quota(&self, now: DateTime<Utc>) -> bool {
        if !self.quota_enabled || self.quota_limit_bytes == 0 || self.quota_cut_active {
            return false;
        }
        if let Some(until) = self.quota_continued_until {
            if now < until {
                return false;
            }
        }
        self.active_period_used_bytes() >= self.quota_limit_bytes
    }
}

/// Live network adapter telemetry paired with its assigned NetworkProfile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveNetworkInfo {
    pub adapter_guid: String,
    pub interface_name: String,
    pub friendly_name: String,
    pub ssid: Option<String>,
    pub kind: NetworkAdapterKind,
    pub is_connected: bool,
    pub is_vpn_or_warp: bool,
    pub ipv4_addresses: Vec<String>,
    pub ipv6_addresses: Vec<String>,
    pub assigned_profile_id: String,
    pub assigned_profile_name: String,
    pub upload_bps: u64,
    pub download_bps: u64,
    pub upload_bytes_session: u64,
    pub download_bytes_session: u64,
}

/// Live per-application traffic metrics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AppTrafficStats {
    pub app_id: String,
    pub exe_path: String,
    pub family_id: String,
    pub upload_bps: u64,
    pub download_bps: u64,
    pub upload_bytes_active_network: u64,
    pub download_bytes_active_network: u64,
    pub upload_bytes_total: u64,
    pub download_bytes_total: u64,
    pub active_connections: u32,
    #[serde(default)]
    pub blocked_attempt_bytes: u64,
}

/// Historical rollup granularity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HistoryGranularity {
    Minute,
    #[default]
    Hourly,
    Daily,
}

impl HistoryGranularity {
    /// Selects `Minute` (<= 6h), `Hourly` (<= 14d), or `Daily` (> 14d) for `[start, end]`.
    pub fn for_time_span(start: DateTime<Utc>, end: DateTime<Utc>) -> Self {
        let secs = end.signed_duration_since(start).num_seconds();
        if secs <= 6 * 3600 {
            Self::Minute
        } else if secs <= 14 * 24 * 3600 {
            Self::Hourly
        } else {
            Self::Daily
        }
    }
}

/// Aggregated traffic bucket for charts and analytics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficHistoryBucket {
    pub bucket_start: DateTime<Utc>,
    pub granularity: HistoryGranularity,
    pub app_id: Option<String>,
    pub network_profile_id: Option<String>,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

/// Aggregated consumption and active time bounds for a single executable within a queried window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPeriodUsage {
    pub app_id: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub first_bucket_at: Option<DateTime<Utc>>,
    pub last_bucket_at: Option<DateTime<Utc>>,
}

/// Time-range traffic usage summary returned by `GetUsageSummary`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageSummaryPayload {
    pub start_time: DateTime<Utc>,
    pub end_time: DateTime<Utc>,
    pub granularity_used: HistoryGranularity,
    pub total_upload_bytes: u64,
    pub total_download_bytes: u64,
    pub per_app: Vec<AppPeriodUsage>,
    pub buckets: Vec<TrafficHistoryBucket>,
}

/// Types of audit & live feed entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityEventKind {
    ConnectionAllowed,
    ConnectionBlocked,
    UpdateBlocked,
    AskToConnectPrompt,
    AskToConnectDecision,
    QuotaWarning,
    QuotaCut,
    QuotaContinue,
    ModeChanged,
    PanicReset,
    ServiceStateChanged,
    NewAppInstalled,
    TimedAllowExpired,
    AutoRuleApplied,
}

/// Single entry in the live activity log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityLogEntry {
    pub id: i64,
    pub timestamp: DateTime<Utc>,
    pub event_kind: ActivityEventKind,
    pub app_id: Option<String>,
    pub app_name: Option<String>,
    pub exe_path: Option<String>,
    pub network_profile_id: Option<String>,
    pub remote_addr: Option<String>,
    pub remote_port: Option<u16>,
    pub protocol: Option<String>,
    pub details: String,
}

/// Status of the WinDivert packet shaper subsystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum WinDivertStatus {
    Active { shaped_apps: usize },
    #[default]
    StandbyNoRules,
    Unavailable { reason: String },
}

/// Overall runtime status of the core service subsystems.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct EngineStatus {
    pub wfp_active: bool,
    pub wfp_filter_count: usize,
    pub etw_active: bool,
    pub windivert_status: WinDivertStatus,
    pub elevated: bool,
    pub service_running: bool,
    pub service_installed: bool,
    pub last_error: Option<String>,
}

/// Snapshot of a Windows Update service before NetLock modified it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WuServiceSnapshot {
    pub service_name: String,
    pub original_start_type: u32,
    pub was_running: bool,
    pub snapshot_taken_at: DateTime<Utc>,
    pub blocked_by_netlock: bool,
}

/// Per-service action outcome during Windows Update blocking or restoration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WuServiceOutcome {
    pub service_name: String,
    pub succeeded: bool,
    pub details: String,
}

/// Outcome report returned when toggling Windows Update Block or restoring services.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct WindowsUpdateBlockReport {
    pub enabled: bool,
    pub wfp_rules_active: bool,
    pub service_outcomes: Vec<WuServiceOutcome>,
    pub restored_from_snapshot: bool,
}

/// Protocol scope for a custom WFP rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CustomRuleProtocol {
    #[default]
    Any,
    Tcp,
    Udp,
}

/// Direction scope for a custom WFP rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CustomRuleDirection {
    #[default]
    Both,
    Outbound,
    Inbound,
}

/// User-defined fine-grained WFP rule (global or per-application IP/CIDR/port/protocol).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub action: RuleAction,
    #[serde(default)]
    pub app_exe_path: Option<String>,
    #[serde(default)]
    pub remote_cidr: Option<String>,
    #[serde(default)]
    pub remote_port_range: Option<String>,
    #[serde(default)]
    pub protocol: CustomRuleProtocol,
    #[serde(default)]
    pub direction: CustomRuleDirection,
    #[serde(default)]
    pub note: Option<String>,
}

/// Match strategy for automatic rules applied to newly discovered executables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AutoRuleMatchKind {
    #[default]
    Publisher,
    Folder,
}

/// Automatic allow/block rule matching a verified Authenticode publisher or install folder prefix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublisherAutoRule {
    pub id: String,
    pub pattern: String,
    #[serde(default)]
    pub match_kind: AutoRuleMatchKind,
    pub action: RuleAction,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub note: Option<String>,
}

/// Three-state policy for an opt-in Windows telemetry / spy blocklist category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryCategoryState {
    #[default]
    Ignore,
    Block,
    Allow,
}

/// Deduplicated dropped-packet event captured from WFP NetEvents (`FwpmNetEventSubscribe0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DroppedPacketEvent {
    pub key: String,
    pub first_seen_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub count: u64,
    pub exe_path: String,
    pub app_name: String,
    pub remote_addr: String,
    pub remote_port: u16,
    pub protocol: String,
    pub direction: String,
    pub filter_id: u64,
    pub filter_name: Option<String>,
}

/// Active temporary allow entry automatically reverted to `Block` when `expires_at` passes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimedAllowEntry {
    pub scope: String,
    pub target_id: String,
    pub label: String,
    pub expires_at: DateTime<Utc>,
}

fn default_widget_speed_unit() -> String {
    "bytes".to_string()
}

fn default_widget_unit_mode() -> String {
    "auto".to_string()
}

fn default_widget_layout() -> String {
    "horizontal".to_string()
}

fn default_widget_network_profile() -> String {
    "all".to_string()
}

/// Global settings synchronized across service SQLite and Tauri UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub locale: String,
    pub theme_mode: String,
    pub primary_color: String,
    pub autostart_enabled: bool,
    pub warp_dns_guard_enabled: bool,
    pub windows_update_block_enabled: bool,
    pub firewall_mode: FirewallMode,
    pub taskbar_widget_enabled: bool,
    pub taskbar_widget_metric: String,
    pub taskbar_widget_show_total: bool,
    pub taskbar_widget_offset_x: i32,
    pub taskbar_widget_offset_y: i32,
    pub notify_on_new_app_install: bool,
    #[serde(default = "default_widget_speed_unit")]
    pub taskbar_widget_speed_unit: String,
    #[serde(default = "default_widget_unit_mode")]
    pub taskbar_widget_unit_mode: String,
    #[serde(default = "default_true")]
    pub taskbar_widget_fixed_width: bool,
    #[serde(default = "default_widget_layout")]
    pub taskbar_widget_layout: String,
    #[serde(default)]
    pub taskbar_widget_show_cpu: bool,
    #[serde(default)]
    pub taskbar_widget_show_ram: bool,
    #[serde(default)]
    pub taskbar_widget_show_sparkline: bool,
    #[serde(default)]
    pub taskbar_widget_multi_monitor: bool,
    #[serde(default)]
    pub taskbar_widget_floating_mode: bool,
    #[serde(default)]
    pub taskbar_widget_click_through: bool,
    #[serde(default = "default_widget_network_profile")]
    pub taskbar_widget_network_profile_id: String,
    #[serde(default = "default_true")]
    pub taskbar_widget_auto_hide_offline: bool,
    #[serde(default)]
    pub telemetry_blocklist_enabled: bool,
    #[serde(default)]
    pub telemetry_categories: std::collections::BTreeMap<String, TelemetryCategoryState>,
    #[serde(default)]
    pub excluded_adapter_guids: Vec<String>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            locale: "ar".to_string(),
            theme_mode: "dark".to_string(),
            primary_color: "#0EA5E9".to_string(),
            autostart_enabled: true,
            warp_dns_guard_enabled: true,
            windows_update_block_enabled: false,
            firewall_mode: FirewallMode::WhitelistGuard,
            taskbar_widget_enabled: false,
            taskbar_widget_metric: "today".to_string(),
            taskbar_widget_show_total: true,
            taskbar_widget_offset_x: 0,
            taskbar_widget_offset_y: 0,
            notify_on_new_app_install: true,
            taskbar_widget_speed_unit: default_widget_speed_unit(),
            taskbar_widget_unit_mode: default_widget_unit_mode(),
            taskbar_widget_fixed_width: true,
            taskbar_widget_layout: default_widget_layout(),
            taskbar_widget_show_cpu: false,
            taskbar_widget_show_ram: false,
            taskbar_widget_show_sparkline: false,
            taskbar_widget_multi_monitor: false,
            taskbar_widget_floating_mode: false,
            taskbar_widget_click_through: false,
            taskbar_widget_network_profile_id: default_widget_network_profile(),
            taskbar_widget_auto_hide_offline: true,
            telemetry_blocklist_enabled: false,
            telemetry_categories: std::collections::BTreeMap::new(),
            excluded_adapter_guids: Vec::new(),
        }
    }
}

/// User response to an Ask-to-Connect popup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AskToConnectDecision {
    AllowWithFamily,
    AllowOnceSession,
    AllowTemporarily { duration_secs: u64 },
    Block,
}

/// User response to a Data Quota alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaDecision {
    Cut,
    Continue,
}

/// Normalizes a Windows executable or folder path for deterministic hashing and grouping.
pub fn normalize_windows_path(path: &str) -> String {
    let trimmed = path.trim().trim_matches('"');
    let without_verbatim = trimmed
        .strip_prefix(r"\\?\")
        .unwrap_or(trimmed);
    without_verbatim.replace('/', "\\").to_ascii_lowercase()
}

/// Extracts parent directory of a normalized Windows path.
pub fn parent_folder(path: &str) -> String {
    let norm = normalize_windows_path(path);
    match norm.rfind('\\') {
        Some(idx) if idx > 0 => norm[..idx].to_string(),
        _ => norm,
    }
}

/// Computes a stable deterministic identifier from a lowercase normalized executable path.
pub fn stable_app_id(exe_path: &str) -> String {
    let norm = normalize_windows_path(exe_path);
    let mut hasher = Sha256::new();
    hasher.update(b"netlock-app:");
    hasher.update(norm.as_bytes());
    let digest = hasher.finalize();
    format!("app_{}", &hex::encode(digest)[..16])
}

/// Computes a stable deterministic family ID from publisher (if verified) and install root.
pub fn stable_family_id(publisher: Option<&str>, install_root: &str) -> String {
    let norm_root = normalize_windows_path(install_root);
    let norm_pub = publisher
        .map(|p| p.trim().to_ascii_lowercase())
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| "unsigned".to_string());
    let mut hasher = Sha256::new();
    hasher.update(b"netlock-family:");
    hasher.update(norm_pub.as_bytes());
    hasher.update(b"|");
    hasher.update(norm_root.as_bytes());
    let digest = hasher.finalize();
    format!("fam_{}", &hex::encode(digest)[..16])
}
