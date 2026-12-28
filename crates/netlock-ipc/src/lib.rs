use chrono::{DateTime, Utc};
pub use netlock_domain as domain;
use netlock_domain::{
    ActiveNetworkInfo, ActivityEventKind, ActivityLogEntry, AppFamily, AppSettings,
    AppTrafficStats, AskToConnectDecision, CoreGuardrail, CustomRule, DroppedPacketEvent,
    EngineStatus, FirewallMode, HistoryGranularity, NetworkProfile, PublisherAutoRule,
    QuotaAction, QuotaDecision, QuotaPeriod, RuleAction, SpeedLimitRule, TimedAllowEntry,
    TrafficHistoryBucket, UsageSummaryPayload, WindowsUpdateBlockReport,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical Windows Named Pipe path served by `netlock-service`.
pub const PIPE_NAME: &str = r"\\.\pipe\NetLockService";

/// Protocol version for compatibility checks between Tauri host and Windows Service.
pub const PROTOCOL_VERSION: u32 = 2;

/// Maximum newline-delimited JSON frame size (16 MiB) to protect against malformed frames.
pub const MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum IpcCodecError {
    #[error("frame exceeds max size ({0} bytes)")]
    FrameTooLarge(usize),
    #[error("json serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Target selector for speed limit updates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scope", content = "id", rename_all = "snake_case")]
pub enum SpeedLimitTarget {
    Family(String),
    Executable(String),
}

/// Request envelope sent from Tauri / CLI clients over `\\.\pipe\NetLockService`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcClientMessage {
    pub id: String,
    #[serde(flatten)]
    pub request: IpcRequest,
}

/// All RPC methods supported by `netlock-service`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    GetSnapshot,
    GetSnapshotLite,
    GetAppIcons {
        app_ids: Vec<String>,
    },
    SubscribeEvents,
    SetFirewallMode {
        mode: FirewallMode,
    },
    SetUpdateBlock {
        enabled: bool,
    },
    SetWarpDnsGuard {
        enabled: bool,
    },
    PanicReset,
    SetFamilyRule {
        family_id: String,
        action: RuleAction,
        #[serde(default)]
        skip_critical: bool,
    },
    SetExecutableRule {
        exe_id: String,
        action: RuleAction,
    },
    SetAppSpeedLimit {
        target: SpeedLimitTarget,
        limit: SpeedLimitRule,
    },
    AddManualApp {
        exe_path: String,
        action: RuleAction,
    },
    ScanApps {
        include_icons: bool,
    },
    GetTrafficStats,
    GetTrafficHistory {
        app_id: Option<String>,
        network_profile_id: Option<String>,
        granularity: HistoryGranularity,
        limit: usize,
    },
    GetUsageSummary {
        start_time: DateTime<Utc>,
        end_time: DateTime<Utc>,
        network_profile_id: Option<String>,
        app_id: Option<String>,
    },
    ListNetworkProfiles,
    UpsertNetworkProfile {
        profile: NetworkProfile,
    },
    DeleteNetworkProfile {
        profile_id: String,
    },
    ListActivityLogs {
        limit: usize,
        offset: usize,
        event_kind: Option<ActivityEventKind>,
    },
    ClearActivityLogs,
    RespondAskToConnect {
        prompt_id: String,
        decision: AskToConnectDecision,
    },
    DismissAskToConnect {
        prompt_id: String,
    },
    RespondQuotaAlert {
        alert_id: String,
        profile_id: String,
        decision: QuotaDecision,
    },
    GetSettings,
    UpdateSettings {
        settings: AppSettings,
    },
    GetGuardrails,
    GetServiceStatus,
    SetTemporaryAllow {
        target: SpeedLimitTarget,
        duration_secs: u64,
    },
    ClearTemporaryAllow {
        target: SpeedLimitTarget,
    },
    ListTimedAllows,
    ListCustomRules,
    UpsertCustomRule {
        rule: CustomRule,
    },
    DeleteCustomRule {
        rule_id: String,
    },
    ListAutoRules,
    UpsertAutoRule {
        rule: PublisherAutoRule,
    },
    DeleteAutoRule {
        rule_id: String,
    },
    GetDroppedPackets {
        #[serde(default)]
        exclude_inbound: bool,
        #[serde(default)]
        limit: usize,
    },
    ClearDroppedPackets,
    ExportConfig,
    ImportConfig {
        bundle_json: String,
        #[serde(default)]
        dry_run: bool,
    },
}

/// Standardized IPC error returned inside failed `IpcServerMessage::Response` frames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcError {
    pub code: String,
    pub message: String,
}

impl IpcError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

/// Complete state snapshot fetched on Tauri startup or reconnect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemSnapshot {
    pub protocol_version: u32,
    pub service_version: String,
    pub engine_status: EngineStatus,
    pub settings: AppSettings,
    pub active_networks: Vec<ActiveNetworkInfo>,
    pub families: Vec<AppFamily>,
    pub traffic_stats: Vec<AppTrafficStats>,
    pub network_profiles: Vec<NetworkProfile>,
    pub guardrails: Vec<CoreGuardrail>,
    pub recent_activity: Vec<ActivityLogEntry>,
    pub update_block_report: WindowsUpdateBlockReport,
}

/// Compact icon payload returned by `GetAppIcons` for lazy on-demand icon loading.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppIconEntry {
    pub id: String,
    pub icon_base64: String,
}

/// Live traffic tick payload (per-app + per-adapter).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficSnapshot {
    pub timestamp: DateTime<Utc>,
    pub total_upload_bps: u64,
    pub total_download_bps: u64,
    pub active_networks: Vec<ActiveNetworkInfo>,
    pub apps: Vec<AppTrafficStats>,
    #[serde(default)]
    pub total_session_download_bytes: u64,
    #[serde(default)]
    pub total_session_upload_bytes: u64,
    #[serde(default)]
    pub total_today_download_bytes: u64,
    #[serde(default)]
    pub total_today_upload_bytes: u64,
    #[serde(default)]
    pub total_month_download_bytes: u64,
    #[serde(default)]
    pub total_month_upload_bytes: u64,
}

/// Firewall state payload after mode / WARP guard switches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallStatePayload {
    pub firewall_mode: FirewallMode,
    pub warp_dns_guard_enabled: bool,
    pub windows_update_block_enabled: bool,
    pub wfp_filter_count: usize,
    pub update_block_report: Option<WindowsUpdateBlockReport>,
}

/// Outcome report after "Restore Default (Panic Reset)".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PanicResetReport {
    pub firewall_mode: FirewallMode,
    pub windows_update_restored: WindowsUpdateBlockReport,
    pub filters_applied: usize,
    pub cleared_session_overrides: usize,
    pub timestamp: DateTime<Utc>,
}

/// Successful response payloads matching `IpcRequest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum IpcResponse {
    Pong {
        version: String,
        protocol_version: u32,
    },
    Subscribed,
    Ok,
    Snapshot(SystemSnapshot),
    AppIcons(Vec<AppIconEntry>),
    FirewallState(FirewallStatePayload),
    UpdateBlockResult(WindowsUpdateBlockReport),
    PanicResetResult(PanicResetReport),
    AppFamily(AppFamily),
    OptionalAppFamily(Option<AppFamily>),
    AppTree(Vec<AppFamily>),
    TrafficStats(TrafficSnapshot),
    TrafficHistory(Vec<TrafficHistoryBucket>),
    UsageSummary(UsageSummaryPayload),
    NetworkProfiles(Vec<NetworkProfile>),
    NetworkProfile(NetworkProfile),
    ActivityLogs(Vec<ActivityLogEntry>),
    Settings(AppSettings),
    Guardrails(Vec<CoreGuardrail>),
    EngineStatus(EngineStatus),
    TimedAllows(Vec<TimedAllowEntry>),
    CustomRules(Vec<CustomRule>),
    CustomRule(CustomRule),
    AutoRules(Vec<PublisherAutoRule>),
    AutoRule(PublisherAutoRule),
    DroppedPackets(Vec<DroppedPacketEvent>),
    ConfigExport(String),
    ConfigImportResult(ConfigImportReport),
}

/// Summary returned when previewing (`dry_run: true`) or applying a JSON backup import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ConfigImportReport {
    pub dry_run: bool,
    pub rules_added_or_updated: usize,
    pub profiles_added_or_updated: usize,
    pub custom_rules_count: usize,
    pub auto_rules_count: usize,
    pub settings_updated: bool,
    pub summary: String,
}

fn default_prompt_reason() -> String {
    "outbound_attempt".to_string()
}

fn default_true() -> bool {
    true
}

/// Ask-to-Connect popup payload pushed to subscribed UI clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskToConnectPrompt {
    pub prompt_id: String,
    pub timestamp: DateTime<Utc>,
    pub app_id: String,
    pub family_id: String,
    pub app_name: String,
    pub exe_path: String,
    pub publisher: Option<String>,
    pub icon_base64: Option<String>,
    pub remote_addr: String,
    pub remote_port: u16,
    pub protocol: String,
    pub network_profile_id: String,
    pub network_name: String,
    pub family_member_count: usize,
    #[serde(default)]
    pub install_dir: Option<String>,
    #[serde(default = "default_prompt_reason")]
    pub reason: String,
    #[serde(default)]
    pub is_new_install: bool,
    #[serde(default = "default_true")]
    pub network_capable: bool,
}

/// Quota threshold reached alert payload (for Cut / Continue prompt).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaAlertPayload {
    pub alert_id: String,
    pub timestamp: DateTime<Utc>,
    pub profile_id: String,
    pub profile_name: String,
    pub period: QuotaPeriod,
    pub action: QuotaAction,
    pub bytes_used: u64,
    pub quota_limit_bytes: u64,
}

/// Asynchronous server-push events streamed over the Named Pipe after `SubscribeEvents`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum IpcEvent {
    TrafficTick(TrafficSnapshot),
    AskToConnect(AskToConnectPrompt),
    QuotaThresholdReached(QuotaAlertPayload),
    QuotaAutoCutApplied(QuotaAlertPayload),
    NetworkChanged {
        active_networks: Vec<ActiveNetworkInfo>,
        applied_profile: NetworkProfile,
    },
    ActivityLogged(ActivityLogEntry),
    EngineStatusChanged(EngineStatus),
    AppTreeUpdated(Vec<AppFamily>),
    SettingsChanged(AppSettings),
}

/// Server-to-client NDJSON envelope over `\\.\pipe\NetLockService`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IpcServerMessage {
    Response {
        id: String,
        ok: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        payload: Option<IpcResponse>,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<IpcError>,
    },
    Event {
        event: IpcEvent,
    },
}

impl IpcServerMessage {
    pub fn ok(id: impl Into<String>, payload: IpcResponse) -> Self {
        Self::Response {
            id: id.into(),
            ok: true,
            payload: Some(payload),
            error: None,
        }
    }

    pub fn err(id: impl Into<String>, error: IpcError) -> Self {
        Self::Response {
            id: id.into(),
            ok: false,
            payload: None,
            error: Some(error),
        }
    }

    pub fn event(event: IpcEvent) -> Self {
        Self::Event { event }
    }
}

/// Serializes any IPC frame as a single UTF-8 NDJSON line.
pub fn encode_line<T: Serialize>(value: &T) -> Result<String, IpcCodecError> {
    let mut line = serde_json::to_string(value)?;
    if line.len() + 1 > MAX_IPC_FRAME_BYTES {
        return Err(IpcCodecError::FrameTooLarge(line.len() + 1));
    }
    line.push('\n');
    Ok(line)
}

pub fn decode_client_message(line: &str) -> Result<IpcClientMessage, IpcCodecError> {
    if line.len() > MAX_IPC_FRAME_BYTES {
        return Err(IpcCodecError::FrameTooLarge(line.len()));
    }
    Ok(serde_json::from_str(line.trim())?)
}

pub fn decode_server_message(line: &str) -> Result<IpcServerMessage, IpcCodecError> {
    if line.len() > MAX_IPC_FRAME_BYTES {
        return Err(IpcCodecError::FrameTooLarge(line.len()));
    }
    Ok(serde_json::from_str(line.trim())?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_client_request_and_server_response() {
        let req = IpcClientMessage {
            id: "req-1".into(),
            request: IpcRequest::SetFirewallMode {
                mode: FirewallMode::WhitelistGuard,
            },
        };
        let encoded = encode_line(&req).expect("encode request");
        assert!(encoded.ends_with('\n'));
        assert!(encoded.contains(r#""method":"set_firewall_mode""#));
        let decoded = decode_client_message(&encoded).expect("decode request");
        assert_eq!(decoded, req);

        let resp = IpcServerMessage::ok(
            "req-1",
            IpcResponse::FirewallState(FirewallStatePayload {
                firewall_mode: FirewallMode::WhitelistGuard,
                warp_dns_guard_enabled: true,
                windows_update_block_enabled: false,
                wfp_filter_count: 14,
                update_block_report: None,
            }),
        );
        let resp_line = encode_line(&resp).expect("encode response");
        let resp_decoded = decode_server_message(&resp_line).expect("decode response");
        assert_eq!(resp_decoded, resp);
    }

    #[test]
    fn roundtrip_server_push_events() {
        let prompt = IpcServerMessage::event(IpcEvent::AskToConnect(AskToConnectPrompt {
            prompt_id: "p-42".into(),
            timestamp: Utc::now(),
            app_id: "app_1234".into(),
            family_id: "fam_1234".into(),
            app_name: "curl.exe".into(),
            exe_path: r"C:\Windows\System32\curl.exe".into(),
            publisher: Some("Microsoft Windows".into()),
            icon_base64: None,
            remote_addr: "1.1.1.1".into(),
            remote_port: 443,
            protocol: "TCP".into(),
            network_profile_id: "__default_unknown__".into(),
            network_name: "Home Wi-Fi".into(),
            family_member_count: 1,
            install_dir: Some(r"C:\Windows\System32".into()),
            reason: "outbound_attempt".into(),
            is_new_install: false,
            network_capable: true,
        }));
        let line = encode_line(&prompt).expect("encode event");
        assert!(line.contains(r#""kind":"event""#));
        assert!(line.contains(r#""type":"ask_to_connect""#));
        let decoded = decode_server_message(&line).expect("decode event");
        assert_eq!(decoded, prompt);

        let settings_ev = IpcServerMessage::event(IpcEvent::SettingsChanged(AppSettings::default()));
        let settings_line = encode_line(&settings_ev).expect("encode settings event");
        assert!(settings_line.contains(r#""type":"settings_changed""#));
        let settings_decoded = decode_server_message(&settings_line).expect("decode settings event");
        assert_eq!(settings_decoded, settings_ev);
    }

    #[test]
    fn rejects_oversized_frames() {
        let huge = "a".repeat(MAX_IPC_FRAME_BYTES + 1);
        let err = decode_client_message(&huge).expect_err("must reject oversized frame");
        assert!(matches!(err, IpcCodecError::FrameTooLarge(_)));
    }

    #[test]
    fn encode_line_checks_trailing_newline_against_max_frame_bytes() {
        // JSON string adds 2 quote bytes + 1 trailing newline = 3 overhead bytes.
        let exact_fit = "a".repeat(MAX_IPC_FRAME_BYTES - 3);
        let ok = encode_line(&exact_fit).expect("exact MAX_IPC_FRAME_BYTES frame fits");
        assert_eq!(ok.len(), MAX_IPC_FRAME_BYTES);

        let one_too_big = "a".repeat(MAX_IPC_FRAME_BYTES - 2);
        let err = encode_line(&one_too_big).expect_err("MAX_IPC_FRAME_BYTES + 1 must fail");
        assert!(matches!(err, IpcCodecError::FrameTooLarge(n) if n == MAX_IPC_FRAME_BYTES + 1));
    }

    #[test]
    fn roundtrip_v2_ipc_variants_and_defaults() {
        assert_eq!(PROTOCOL_VERSION, 2);

        for (req, expected_method) in [
            (IpcRequest::GetSnapshotLite, r#""method":"get_snapshot_lite""#),
            (
                IpcRequest::GetAppIcons {
                    app_ids: vec!["app_1".into(), "fam_2".into()],
                },
                r#""method":"get_app_icons""#,
            ),
            (
                IpcRequest::DismissAskToConnect {
                    prompt_id: "p-99".into(),
                },
                r#""method":"dismiss_ask_to_connect""#,
            ),
        ] {
            let msg = IpcClientMessage {
                id: "v2-req".into(),
                request: req,
            };
            let line = encode_line(&msg).expect("encode v2 request");
            assert!(line.contains(expected_method), "missing {expected_method} in {line}");
            assert_eq!(decode_client_message(&line).expect("decode v2 request"), msg);
        }

        let icon_resp = IpcServerMessage::ok(
            "v2-icons",
            IpcResponse::AppIcons(vec![AppIconEntry {
                id: "app_1".into(),
                icon_base64: "data:image/png;base64,AAAA".into(),
            }]),
        );
        let icon_line = encode_line(&icon_resp).expect("encode app_icons");
        assert!(icon_line.contains(r#""type":"app_icons""#));
        assert_eq!(decode_server_message(&icon_line).expect("decode app_icons"), icon_resp);

        // Legacy v1 AskToConnectPrompt defaults new fields cleanly
        let legacy_prompt_json = r#"{
            "prompt_id": "p-1",
            "timestamp": "2026-01-01T00:00:00Z",
            "app_id": "app_1",
            "family_id": "fam_1",
            "app_name": "app.exe",
            "exe_path": "C:\\app.exe",
            "publisher": null,
            "icon_base64": null,
            "remote_addr": "1.1.1.1",
            "remote_port": 443,
            "protocol": "TCP",
            "network_profile_id": "__default_unknown__",
            "network_name": "Default",
            "family_member_count": 1
        }"#;
        let prompt: AskToConnectPrompt =
            serde_json::from_str(legacy_prompt_json).expect("decode legacy prompt");
        assert_eq!(prompt.install_dir, None);
        assert_eq!(prompt.reason, "outbound_attempt");
        assert!(!prompt.is_new_install);
        assert!(prompt.network_capable);

        // Legacy v1 TrafficSnapshot defaults total counters to 0
        let legacy_snap_json = r#"{
            "timestamp": "2026-01-01T00:00:00Z",
            "total_upload_bps": 10,
            "total_download_bps": 20,
            "active_networks": [],
            "apps": []
        }"#;
        let snap: TrafficSnapshot =
            serde_json::from_str(legacy_snap_json).expect("decode legacy snapshot");
        assert_eq!(snap.total_session_download_bytes, 0);
        assert_eq!(snap.total_session_upload_bytes, 0);
        assert_eq!(snap.total_today_download_bytes, 0);
        assert_eq!(snap.total_today_upload_bytes, 0);
        assert_eq!(snap.total_month_download_bytes, 0);
        assert_eq!(snap.total_month_upload_bytes, 0);
    }
}
