use std::collections::{BTreeMap, HashSet};
use std::ffi::c_void;
use std::net::Ipv4Addr;
use std::path::Path;

use netlock_domain::{
    AppFamily, CustomRule, CustomRuleDirection, CustomRuleProtocol, DomainError, DomainResult,
    EngineStatus, FirewallEngine, FirewallMode, RuleAction, TelemetryCategoryState,
    normalize_windows_path,
};
use parking_lot::Mutex;
use tracing::{debug, info, warn};
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    ERROR_BAD_NETPATH, ERROR_BAD_NET_NAME, ERROR_FILE_NOT_FOUND, ERROR_INVALID_DRIVE,
    ERROR_NOT_READY, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS, HANDLE,
};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
    FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0, FWP_MATCH_EQUAL,
    FWP_MATCH_FLAGS_ALL_SET, FWP_MATCH_RANGE, FWP_RANGE0, FWP_RANGE_TYPE, FWP_UINT16,
    FWP_UINT32, FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_VALUE0, FWPM_ACTION0,
    FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_FLAGS, FWPM_CONDITION_IP_LOCAL_PORT,
    FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT,
    FWPM_DISPLAY_DATA0,
    FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_FILTER_ENUM_TEMPLATE0, FWPM_FILTER_FLAG_NONE,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_PROVIDER0,
    FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FwpmEngineClose0, FwpmEngineOpen0,
    FwpmFilterAdd0, FwpmFilterCreateEnumHandle0, FwpmFilterDeleteById0,
    FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0, FwpmGetAppIdFromFileName0,
    FwpmProviderAdd0, FwpmProviderGetByKey0, FwpmSubLayerAdd0, FwpmSubLayerGetByKey0,
    FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0,
};
use windows::Win32::System::Rpc::RPC_C_AUTHN_DEFAULT;

use crate::win_utils::{is_process_elevated, to_wide_null, windows_root};

/// NetLock WFP Provider key.
pub const NETLOCK_PROVIDER_KEY: GUID = GUID::from_u128(0xa48e2932_7c90_4a13_b91e_3c1a9f10b801);
/// NetLock WFP Sublayer key (evaluates at ALE layers BEFORE VPN/WARP tunnel encapsulation).
pub const NETLOCK_SUBLAYER_KEY: GUID = GUID::from_u128(0xa48e2932_7c90_4a13_b91e_3c1a9f10b802);

const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;

/// Well-known encrypted DNS (DoH) resolver IPv4 addresses allowed exclusively for `svchost.exe` (Dnscache)
/// when `warp_dns_guard_enabled` is active, preventing `wuauserv`/`BITS`/`DoSvc` inside `svchost.exe`
/// from using port 443 to reach Microsoft CDN / Windows Update endpoints.
const KNOWN_DOH_RESOLVERS_V4: &[Ipv4Addr] = &[
    Ipv4Addr::new(1, 1, 1, 1),
    Ipv4Addr::new(1, 0, 0, 1),
    Ipv4Addr::new(8, 8, 8, 8),
    Ipv4Addr::new(8, 8, 4, 4),
    Ipv4Addr::new(9, 9, 9, 9),
    Ipv4Addr::new(149, 112, 112, 112),
    Ipv4Addr::new(94, 140, 14, 14),
    Ipv4Addr::new(94, 140, 15, 15),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterActionKind {
    Permit,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterConditionSpec {
    Loopback,
    AppExePath(String),
    RemotePort(u16),
    RemotePortRange(u16, u16),
    LocalPort(u16),
    RemoteIpv4(Ipv4Addr),
    RemoteIpv4Mask(Ipv4Addr, u32),
    IpProtocol(u8),
}

/// Parses an IPv4 address or CIDR string (e.g. `192.168.1.0/24` or `1.1.1.1`) into `(addr, mask)`.
pub fn parse_ipv4_cidr(input: &str) -> Option<(Ipv4Addr, u32)> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let ip: Ipv4Addr = ip_part.trim().parse().ok()?;
        let prefix: u32 = prefix_part.trim().parse().ok()?;
        if prefix > 32 {
            return None;
        }
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        Some((ip, mask))
    } else {
        let ip: Ipv4Addr = trimmed.parse().ok()?;
        Some((ip, u32::MAX))
    }
}

/// Parses a single port (`443`) or inclusive port range (`49152-65534`).
pub fn parse_port_range(input: &str) -> Option<(u16, u16)> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((a, b)) = trimmed.split_once('-') {
        let lo: u16 = a.trim().parse().ok()?;
        let hi: u16 = b.trim().parse().ok()?;
        if lo == 0 || hi == 0 {
            return None;
        }
        Some((lo.min(hi), lo.max(hi)))
    } else {
        let port: u16 = trimmed.parse().ok()?;
        if port == 0 {
            return None;
        }
        Some((port, port))
    }
}

/// Compiles user-defined custom rules (weight 11 for Block, weight 7 for Allow)
/// plus opt-in telemetry blocklist CIDR blocks (weight 11).
pub fn build_extra_policy_filters(
    mode: FirewallMode,
    quota_cut_active: bool,
    custom_rules: &[CustomRule],
    telemetry_enabled: bool,
    telemetry_categories: &BTreeMap<String, TelemetryCategoryState>,
) -> Vec<PlannedFilter> {
    if mode == FirewallMode::Paused {
        return Vec::new();
    }
    let mut plan = Vec::new();

    for rule in custom_rules {
        if !rule.enabled {
            continue;
        }
        let (action, weight) = match rule.action {
            RuleAction::Block => (FilterActionKind::Block, 11),
            RuleAction::Allow => {
                if quota_cut_active {
                    continue;
                }
                (FilterActionKind::Permit, 7)
            }
            RuleAction::Inherit => continue,
        };

        let mut conditions = Vec::new();
        if let Some(ref exe) = rule.app_exe_path {
            let trimmed = exe.trim();
            if !trimmed.is_empty() {
                conditions.push(FilterConditionSpec::AppExePath(trimmed.to_string()));
            }
        }
        let mut ip_scope = IpFamilyScope::Both;
        if let Some(ref cidr) = rule.remote_cidr {
            if let Some((addr, mask)) = parse_ipv4_cidr(cidr) {
                conditions.push(FilterConditionSpec::RemoteIpv4Mask(addr, mask));
                ip_scope = IpFamilyScope::V4Only;
            } else {
                continue;
            }
        }
        if let Some(ref pr) = rule.remote_port_range {
            if let Some((lo, hi)) = parse_port_range(pr) {
                if lo == hi {
                    conditions.push(FilterConditionSpec::RemotePort(lo));
                } else {
                    conditions.push(FilterConditionSpec::RemotePortRange(lo, hi));
                }
            } else {
                continue;
            }
        }
        match rule.protocol {
            CustomRuleProtocol::Any => {}
            CustomRuleProtocol::Tcp => conditions.push(FilterConditionSpec::IpProtocol(6)),
            CustomRuleProtocol::Udp => conditions.push(FilterConditionSpec::IpProtocol(17)),
        }
        if conditions.is_empty() {
            continue;
        }
        let include_inbound_accept = !matches!(rule.direction, CustomRuleDirection::Outbound);
        plan.push(PlannedFilter {
            name: format!("NetLock Custom: {}", rule.name),
            weight,
            action,
            conditions,
            ip_scope,
            include_inbound_accept,
        });
    }

    for (cat_id, addr, mask) in
        crate::telemetry_blocklist::active_telemetry_block_cidrs(telemetry_enabled, telemetry_categories)
    {
        plan.push(PlannedFilter {
            name: format!("NetLock Telemetry Block ({cat_id}): {addr}"),
            weight: 11,
            action: FilterActionKind::Block,
            conditions: vec![FilterConditionSpec::RemoteIpv4Mask(addr, mask)],
            ip_scope: IpFamilyScope::V4Only,
            include_inbound_accept: false,
        });
    }

    plan
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpFamilyScope {
    Both,
    V4Only,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedFilter {
    pub name: String,
    pub weight: u8,
    pub action: FilterActionKind,
    /// Empty means match all traffic on the selected ALE layers (catch-all or quota cut).
    pub conditions: Vec<FilterConditionSpec>,
    pub ip_scope: IpFamilyScope,
    /// When true, applied to both CONNECT and RECV_ACCEPT; otherwise CONNECT only.
    pub include_inbound_accept: bool,
}

fn is_forbidden_blanket_allow(norm_path: &str, blocked_wu_paths: &HashSet<String>) -> bool {
    norm_path.ends_with(r"\svchost.exe")
        || norm_path == "svchost.exe"
        || blocked_wu_paths.contains(norm_path)
}

/// Pure, unit-testable WFP policy compiler.
///
/// Every port-based guardrail is strictly bound to its owning system/tunnel executable
/// (`svchost.exe`, `mstsc.exe`, `warp-svc.exe`) via `FWPM_CONDITION_ALE_APP_ID` so
/// arbitrary blocked apps can never bypass `WhitelistGuard` or `WindowsUpdateBlock`
/// by connecting to guardrail ports or piggybacking on a blanket `svchost.exe` permit.
#[allow(clippy::too_many_arguments)]
pub fn build_policy_plan(
    mode: FirewallMode,
    warp_dns_guard_enabled: bool,
    update_block_enabled: bool,
    quota_cut_active: bool,
    families: &[AppFamily],
    session_allow_exes: &[String],
    scoped_allow_exes: &[String],
    self_exe_path: Option<&str>,
) -> Vec<PlannedFilter> {
    if mode == FirewallMode::Paused {
        return Vec::new();
    }

    let mut plan = Vec::new();
    let win_root = windows_root();
    let svchost = format!(r"{win_root}\System32\svchost.exe");
    let mstsc = format!(r"{win_root}\System32\mstsc.exe");

    // 1. Immutable Core Guardrails (Weight 15)
    plan.push(PlannedFilter {
        name: "NetLock Guardrail: Loopback".into(),
        weight: 15,
        action: FilterActionKind::Permit,
        conditions: vec![FilterConditionSpec::Loopback],
        ip_scope: IpFamilyScope::Both,
        include_inbound_accept: true,
    });

    // Bind DHCP client/server ports strictly to svchost.exe
    for (label, cond) in [
        ("DHCPv4 Server 67", FilterConditionSpec::RemotePort(67)),
        ("DHCPv4 Client 68", FilterConditionSpec::LocalPort(68)),
        ("DHCPv6 Client 546", FilterConditionSpec::LocalPort(546)),
        ("DHCPv6 Server 547", FilterConditionSpec::RemotePort(547)),
    ] {
        plan.push(PlannedFilter {
            name: format!("NetLock Guardrail: {label} (svchost)"),
            weight: 15,
            action: FilterActionKind::Permit,
            conditions: vec![FilterConditionSpec::AppExePath(svchost.clone()), cond],
            ip_scope: IpFamilyScope::Both,
            include_inbound_accept: true,
        });
    }

    // Bind System DNS Client port 53 strictly to svchost.exe
    plan.push(PlannedFilter {
        name: "NetLock Guardrail: DNS Client 53 (svchost)".into(),
        weight: 15,
        action: FilterActionKind::Permit,
        conditions: vec![
            FilterConditionSpec::AppExePath(svchost.clone()),
            FilterConditionSpec::RemotePort(53),
        ],
        ip_scope: IpFamilyScope::Both,
        include_inbound_accept: false,
    });

    // Bind RDP Server inbound 3389 strictly to svchost.exe (TermService)
    plan.push(PlannedFilter {
        name: "NetLock Guardrail: RDP Host Inbound 3389 (svchost)".into(),
        weight: 15,
        action: FilterActionKind::Permit,
        conditions: vec![
            FilterConditionSpec::AppExePath(svchost.clone()),
            FilterConditionSpec::LocalPort(3389),
        ],
        ip_scope: IpFamilyScope::Both,
        include_inbound_accept: true,
    });
    // Bind RDP Client outbound 3389 strictly to mstsc.exe
    plan.push(PlannedFilter {
        name: "NetLock Guardrail: RDP Client Outbound 3389 (mstsc)".into(),
        weight: 15,
        action: FilterActionKind::Permit,
        conditions: vec![
            FilterConditionSpec::AppExePath(mstsc),
            FilterConditionSpec::RemotePort(3389),
        ],
        ip_scope: IpFamilyScope::Both,
        include_inbound_accept: false,
    });

    let mut seen_allow_paths = HashSet::new();
    if let Some(self_path) = self_exe_path {
        let norm = normalize_windows_path(self_path);
        if seen_allow_paths.insert(norm) {
            plan.push(PlannedFilter {
                name: "NetLock Guardrail: Self Service".into(),
                weight: 15,
                action: FilterActionKind::Permit,
                conditions: vec![FilterConditionSpec::AppExePath(self_path.to_string())],
                ip_scope: IpFamilyScope::Both,
                include_inbound_accept: true,
            });
        }
        // Protect companion desktop UI binary (`netlock.exe`) if co-located or parent-installed
        if let Some(dir) = Path::new(self_path).parent() {
            for base in [Some(dir), dir.parent()].into_iter().flatten() {
                let ui_exe = base.join("netlock.exe");
                if ui_exe.exists() {
                    let ui_str = ui_exe.to_string_lossy().into_owned();
                    let ui_norm = normalize_windows_path(&ui_str);
                    if seen_allow_paths.insert(ui_norm) {
                        plan.push(PlannedFilter {
                            name: "NetLock Guardrail: Desktop UI".into(),
                            weight: 15,
                            action: FilterActionKind::Permit,
                            conditions: vec![FilterConditionSpec::AppExePath(ui_str)],
                            ip_scope: IpFamilyScope::Both,
                            include_inbound_accept: true,
                        });
                    }
                }
            }
        }
    }

    // 2. Windows Update Blocker (Weight 14)
    let mut blocked_wu_paths = HashSet::new();
    if update_block_enabled {
        let wu_candidates = [
            format!(r"{win_root}\System32\UsoClient.exe"),
            format!(r"{win_root}\System32\wuauclt.exe"),
            format!(r"{win_root}\System32\WaaSMedicAgent.exe"),
            format!(r"{win_root}\System32\MoUsoCoreWorker.exe"),
            format!(r"{win_root}\UUS\amd64\MoUsoCoreWorker.exe"),
            format!(r"{win_root}\System32\bitsadmin.exe"),
            format!(r"{win_root}\System32\sihclient.exe"),
            format!(r"{win_root}\System32\uhssvc.exe"),
        ];
        for path in wu_candidates {
            let norm = normalize_windows_path(&path);
            if blocked_wu_paths.insert(norm) && Path::new(&path).exists() {
                plan.push(PlannedFilter {
                    name: format!("NetLock Update Block: {path}"),
                    weight: 14,
                    action: FilterActionKind::Block,
                    conditions: vec![FilterConditionSpec::AppExePath(path)],
                    ip_scope: IpFamilyScope::Both,
                    include_inbound_accept: true,
                });
            }
        }
    }

    // 3. Quota Cut active on current network (Weight 13)
    if quota_cut_active {
        plan.push(PlannedFilter {
            name: "NetLock Quota Cut: Block Non-Guardrail Traffic".into(),
            weight: 13,
            action: FilterActionKind::Block,
            conditions: Vec::new(),
            ip_scope: IpFamilyScope::Both,
            include_inbound_accept: true,
        });
    }

    // 4. Cloudflare WARP & Encrypted DNS Guard (Weight 12; skipped while quota cut is active)
    if warp_dns_guard_enabled && !quota_cut_active {
        let program_files = std::env::var("ProgramFiles")
            .unwrap_or_else(|_| r"C:\Program Files".to_string());
        let warp_candidates = [
            format!(r"{program_files}\Cloudflare\Cloudflare WARP\warp-svc.exe"),
            format!(r"{program_files}\Cloudflare\Cloudflare WARP\Cloudflare WARP.exe"),
        ];
        for path in warp_candidates {
            let norm = normalize_windows_path(&path);
            if Path::new(&path).exists() && seen_allow_paths.insert(norm) {
                plan.push(PlannedFilter {
                    name: format!("NetLock WARP Guard: {path}"),
                    weight: 12,
                    action: FilterActionKind::Permit,
                    conditions: vec![FilterConditionSpec::AppExePath(path)],
                    ip_scope: IpFamilyScope::Both,
                    include_inbound_accept: true,
                });
            }
        }

        // Bind DoT (853) & DNSCrypt (5443) strictly to svchost.exe (Dnscache)
        for port in [853u16, 5443] {
            plan.push(PlannedFilter {
                name: format!("NetLock Encrypted DNS Port {port} (svchost)"),
                weight: 12,
                action: FilterActionKind::Permit,
                conditions: vec![
                    FilterConditionSpec::AppExePath(svchost.clone()),
                    FilterConditionSpec::RemotePort(port),
                ],
                ip_scope: IpFamilyScope::Both,
                include_inbound_accept: false,
            });
        }

        // Bind DoH (443) strictly to svchost.exe AND known DoH resolver IPs (never blanket svchost 443!)
        for &ip in KNOWN_DOH_RESOLVERS_V4 {
            plan.push(PlannedFilter {
                name: format!("NetLock DoH Guard {ip}:443 (svchost)"),
                weight: 12,
                action: FilterActionKind::Permit,
                conditions: vec![
                    FilterConditionSpec::AppExePath(svchost.clone()),
                    FilterConditionSpec::RemoteIpv4(ip),
                    FilterConditionSpec::RemotePort(443),
                ],
                ip_scope: IpFamilyScope::V4Only,
                include_inbound_accept: false,
            });
        }
    }

    // 5. Family & Child Executable Rules (Weights 10 for explicit Block, 8 for Allow)
    let temporary_allow_set: HashSet<String> = if !quota_cut_active {
        session_allow_exes
            .iter()
            .chain(scoped_allow_exes.iter())
            .map(|p| normalize_windows_path(p))
            .filter(|norm| !is_forbidden_blanket_allow(norm, &blocked_wu_paths))
            .collect()
    } else {
        HashSet::new()
    };

    let mut seen_block_paths = HashSet::new();
    for family in families {
        for exe in &family.executables {
            let norm = normalize_windows_path(&exe.exe_path);
            if blocked_wu_paths.contains(&norm) {
                continue;
            }
            match family.effective_action_for(&exe.id) {
                RuleAction::Allow => {
                    if !quota_cut_active
                        && !is_forbidden_blanket_allow(&norm, &blocked_wu_paths)
                        && seen_allow_paths.insert(norm)
                    {
                        plan.push(PlannedFilter {
                            name: format!("NetLock Allow: {}", exe.name),
                            weight: 8,
                            action: FilterActionKind::Permit,
                            conditions: vec![FilterConditionSpec::AppExePath(exe.exe_path.clone())],
                            ip_scope: IpFamilyScope::Both,
                            include_inbound_accept: true,
                        });
                    }
                }
                RuleAction::Block => {
                    if temporary_allow_set.contains(&norm) {
                        // Active Session or Scoped Runtime Permit overrides default/standalone Block while running under an Allow parent
                        continue;
                    }
                    // In WhitelistGuard mode, non-network-capable executables are already covered
                    // by the weight-1 catch-all Block, avoiding thousands of redundant WFP filters.
                    if mode == FirewallMode::WhitelistGuard
                        && !exe.network_capable
                        && !seen_allow_paths.contains(&norm)
                    {
                        continue;
                    }
                    if seen_block_paths.insert(norm) {
                        plan.push(PlannedFilter {
                            name: format!("NetLock Block: {}", exe.name),
                            weight: 10,
                            action: FilterActionKind::Block,
                            conditions: vec![FilterConditionSpec::AppExePath(exe.exe_path.clone())],
                            ip_scope: IpFamilyScope::Both,
                            include_inbound_accept: true,
                        });
                    }
                }
                RuleAction::Inherit => {}
            }
        }
    }

    // 6. Temporary Session Permits (Ask-to-Connect) & Scoped Runtime Permits
    if !quota_cut_active {
        for exe_path in session_allow_exes {
            let norm = normalize_windows_path(exe_path);
            if is_forbidden_blanket_allow(&norm, &blocked_wu_paths) {
                continue;
            }
            if seen_allow_paths.insert(norm) {
                plan.push(PlannedFilter {
                    name: format!("NetLock Session Permit: {exe_path}"),
                    weight: 9,
                    action: FilterActionKind::Permit,
                    conditions: vec![FilterConditionSpec::AppExePath(exe_path.clone())],
                    ip_scope: IpFamilyScope::Both,
                    include_inbound_accept: true,
                });
            }
        }
        for exe_path in scoped_allow_exes {
            let norm = normalize_windows_path(exe_path);
            if is_forbidden_blanket_allow(&norm, &blocked_wu_paths) {
                continue;
            }
            if seen_allow_paths.insert(norm) {
                plan.push(PlannedFilter {
                    name: format!("NetLock Scoped Runtime Permit: {exe_path}"),
                    weight: 9,
                    action: FilterActionKind::Permit,
                    conditions: vec![FilterConditionSpec::AppExePath(exe_path.clone())],
                    ip_scope: IpFamilyScope::Both,
                    include_inbound_accept: true,
                });
            }
        }
    }

    // 7. Whitelist Guard Default Catch-All Block (Weight 1)
    if mode == FirewallMode::WhitelistGuard && !quota_cut_active {
        plan.push(PlannedFilter {
            name: "NetLock Whitelist Guard: Default Block Non-Whitelisted".into(),
            weight: 1,
            action: FilterActionKind::Block,
            conditions: Vec::new(),
            ip_scope: IpFamilyScope::Both,
            include_inbound_accept: true,
        });
    }

    plan
}

struct WfpState {
    handle: Option<HANDLE>,
    active_filter_ids: Vec<u64>,
    last_error: Option<String>,
    custom_rules: Vec<CustomRule>,
    telemetry_enabled: bool,
    telemetry_categories: BTreeMap<String, TelemetryCategoryState>,
}

unsafe impl Send for WfpState {}

/// Real Windows Filtering Platform engine enforcing ALE pre-VPN rules.
pub struct WfpFirewallEngine {
    state: Mutex<WfpState>,
    elevated: bool,
}

impl Default for WfpFirewallEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for WfpFirewallEngine {
    fn drop(&mut self) {
        let mut st = self.state.lock();
        if let Some(handle) = st.handle.take() {
            unsafe {
                let _ = FwpmEngineClose0(handle);
            }
        }
    }
}

impl WfpFirewallEngine {
    pub fn new() -> Self {
        let elevated = is_process_elevated();
        let mut st = WfpState {
            handle: None,
            active_filter_ids: Vec::new(),
            last_error: None,
            custom_rules: Vec::new(),
            telemetry_enabled: false,
            telemetry_categories: BTreeMap::new(),
        };
        if let Err(err) = Self::ensure_session_locked(&mut st) {
            warn!("WFP engine standby (non-fatal if non-elevated): {err}");
            st.last_error = Some(err.to_string());
        }
        Self {
            state: Mutex::new(st),
            elevated,
        }
    }

    fn ensure_session_locked(st: &mut WfpState) -> DomainResult<HANDLE> {
        if let Some(h) = st.handle {
            return Ok(h);
        }

        let mut name_w = to_wide_null("NetLock WFP Session");
        let mut desc_w = to_wide_null("NetLock ALE pre-VPN firewall session");
        let session = FWPM_SESSION0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name_w.as_mut_ptr()),
                description: PWSTR(desc_w.as_mut_ptr()),
            },
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };

        let mut engine_handle = HANDLE::default();
        let rc = unsafe {
            FwpmEngineOpen0(
                PCWSTR::null(),
                RPC_C_AUTHN_DEFAULT as u32,
                None,
                Some(&session),
                &mut engine_handle,
            )
        };
        if rc != ERROR_SUCCESS.0 || engine_handle.is_invalid() {
            return Err(DomainError::Engine(format!(
                "FwpmEngineOpen0 failed with Win32 status 0x{rc:08X}"
            )));
        }

        if let Err(e) = unsafe { Self::ensure_provider_and_sublayer(engine_handle) } {
            unsafe {
                let _ = FwpmEngineClose0(engine_handle);
            }
            return Err(e);
        }

        st.handle = Some(engine_handle);
        st.last_error = None;
        info!("WFP engine session initialized (dynamic safety session)");
        Ok(engine_handle)
    }

    unsafe fn ensure_provider_and_sublayer(engine: HANDLE) -> DomainResult<()> {
        let mut prov_ptr = std::ptr::null_mut();
        let rc_get = FwpmProviderGetByKey0(engine, &NETLOCK_PROVIDER_KEY, &mut prov_ptr);
        if rc_get == ERROR_SUCCESS.0 && !prov_ptr.is_null() {
            FwpmFreeMemory0(&mut prov_ptr as *mut _ as *mut *mut c_void);
        } else {
            let mut name_w = to_wide_null("NetLock Firewall Provider");
            let mut desc_w = to_wide_null("NetLock pre-VPN ALE firewall provider");
            let provider = FWPM_PROVIDER0 {
                providerKey: NETLOCK_PROVIDER_KEY,
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(name_w.as_mut_ptr()),
                    description: PWSTR(desc_w.as_mut_ptr()),
                },
                ..Default::default()
            };
            let rc = FwpmProviderAdd0(engine, &provider, None);
            if rc != ERROR_SUCCESS.0 && rc != FWP_E_ALREADY_EXISTS {
                return Err(DomainError::Engine(format!(
                    "FwpmProviderAdd0 failed: 0x{rc:08X}"
                )));
            }
        }

        let mut sub_ptr = std::ptr::null_mut();
        let rc_sub = FwpmSubLayerGetByKey0(engine, &NETLOCK_SUBLAYER_KEY, &mut sub_ptr);
        if rc_sub == ERROR_SUCCESS.0 && !sub_ptr.is_null() {
            FwpmFreeMemory0(&mut sub_ptr as *mut _ as *mut *mut c_void);
        } else {
            let mut name_w = to_wide_null("NetLock ALE Sublayer");
            let mut desc_w = to_wide_null("Evaluates ALE_APP_ID before VPN/WARP encapsulation");
            let mut provider_key = NETLOCK_PROVIDER_KEY;
            let sublayer = FWPM_SUBLAYER0 {
                subLayerKey: NETLOCK_SUBLAYER_KEY,
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(name_w.as_mut_ptr()),
                    description: PWSTR(desc_w.as_mut_ptr()),
                },
                providerKey: &mut provider_key,
                weight: u16::MAX - 10,
                ..Default::default()
            };
            let rc = FwpmSubLayerAdd0(engine, &sublayer, None);
            if rc != ERROR_SUCCESS.0 && rc != FWP_E_ALREADY_EXISTS {
                return Err(DomainError::Engine(format!(
                    "FwpmSubLayerAdd0 failed: 0x{rc:08X}"
                )));
            }
        }
        Ok(())
    }

    unsafe fn purge_our_filters(engine: HANDLE, tracked_ids: &[u64]) {
        for &id in tracked_ids {
            let _ = FwpmFilterDeleteById0(engine, id);
        }
        let mut provider_key = NETLOCK_PROVIDER_KEY;
        let template = FWPM_FILTER_ENUM_TEMPLATE0 {
            providerKey: &mut provider_key,
            actionMask: u32::MAX,
            ..Default::default()
        };
        let mut enum_handle = HANDLE::default();
        if FwpmFilterCreateEnumHandle0(engine, Some(&template), &mut enum_handle) == ERROR_SUCCESS.0 {
            loop {
                let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
                let mut count = 0u32;
                if FwpmFilterEnum0(engine, enum_handle, 64, &mut entries, &mut count) != ERROR_SUCCESS.0
                    || count == 0
                    || entries.is_null()
                {
                    break;
                }
                let slice = std::slice::from_raw_parts(entries, count as usize);
                for &filter_ptr in slice {
                    if !filter_ptr.is_null() {
                        let _ = FwpmFilterDeleteById0(engine, (*filter_ptr).filterId);
                    }
                }
                FwpmFreeMemory0(&mut entries as *mut _ as *mut *mut c_void);
            }
            let _ = FwpmFilterDestroyEnumHandle0(engine, enum_handle);
        }
    }

    unsafe fn add_planned_filter(
        engine: HANDLE,
        planned: &PlannedFilter,
        out_ids: &mut Vec<u64>,
        warnings: &mut Vec<String>,
    ) -> DomainResult<()> {
        let layers: &[GUID] = match (planned.ip_scope, planned.include_inbound_accept) {
            (IpFamilyScope::Both, true) => &[
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            ],
            (IpFamilyScope::Both, false) => &[
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            ],
            (IpFamilyScope::V4Only, true) => &[
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            ],
            (IpFamilyScope::V4Only, false) => &[FWPM_LAYER_ALE_AUTH_CONNECT_V4],
        };

        // Hold heap allocations alive until all layer filters are added, then free cleanly!
        let mut app_blobs: Vec<*mut FWP_BYTE_BLOB> = Vec::new();
        let mut v4_masks: Vec<Box<FWP_V4_ADDR_AND_MASK>> = Vec::new();
        let mut ranges: Vec<Box<FWP_RANGE0>> = Vec::new();
        let mut cond_arr = Vec::with_capacity(planned.conditions.len());

        for spec in &planned.conditions {
            match spec {
                FilterConditionSpec::Loopback => {
                    let mut cond = FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_FLAGS,
                        matchType: FWP_MATCH_FLAGS_ALL_SET,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT32,
                            ..Default::default()
                        },
                    };
                    cond.conditionValue.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
                    cond_arr.push(cond);
                }
                FilterConditionSpec::RemotePort(port) => {
                    let mut cond = FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT16,
                            ..Default::default()
                        },
                    };
                    cond.conditionValue.Anonymous.uint16 = *port;
                    cond_arr.push(cond);
                }
                FilterConditionSpec::LocalPort(port) => {
                    let mut cond = FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_LOCAL_PORT,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT16,
                            ..Default::default()
                        },
                    };
                    cond.conditionValue.Anonymous.uint16 = *port;
                    cond_arr.push(cond);
                }
                FilterConditionSpec::RemoteIpv4(ip) => {
                    let mut addr_mask = Box::new(FWP_V4_ADDR_AND_MASK {
                        addr: u32::from(*ip),
                        mask: u32::MAX,
                    });
                    let mut cond = FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_V4_ADDR_MASK,
                            ..Default::default()
                        },
                    };
                    cond.conditionValue.Anonymous.v4AddrMask = addr_mask.as_mut();
                    v4_masks.push(addr_mask);
                    cond_arr.push(cond);
                }
                FilterConditionSpec::RemoteIpv4Mask(ip, mask) => {
                    let mut addr_mask = Box::new(FWP_V4_ADDR_AND_MASK {
                        addr: u32::from(*ip),
                        mask: *mask,
                    });
                    let mut cond = FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_V4_ADDR_MASK,
                            ..Default::default()
                        },
                    };
                    cond.conditionValue.Anonymous.v4AddrMask = addr_mask.as_mut();
                    v4_masks.push(addr_mask);
                    cond_arr.push(cond);
                }
                FilterConditionSpec::RemotePortRange(lo, hi) => {
                    let mut range = Box::new(FWP_RANGE0 {
                        valueLow: FWP_VALUE0 {
                            r#type: FWP_UINT16,
                            ..Default::default()
                        },
                        valueHigh: FWP_VALUE0 {
                            r#type: FWP_UINT16,
                            ..Default::default()
                        },
                    });
                    range.valueLow.Anonymous.uint16 = *lo;
                    range.valueHigh.Anonymous.uint16 = *hi;
                    let mut cond = FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                        matchType: FWP_MATCH_RANGE,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_RANGE_TYPE,
                            ..Default::default()
                        },
                    };
                    cond.conditionValue.Anonymous.rangeValue = range.as_mut();
                    ranges.push(range);
                    cond_arr.push(cond);
                }
                FilterConditionSpec::IpProtocol(proto) => {
                    let mut cond = FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_UINT8,
                            ..Default::default()
                        },
                    };
                    cond.conditionValue.Anonymous.uint8 = *proto;
                    cond_arr.push(cond);
                }
                FilterConditionSpec::AppExePath(path) => {
                    let wide = to_wide_null(path);
                    let mut app_blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
                    let rc = FwpmGetAppIdFromFileName0(PCWSTR(wide.as_ptr()), &mut app_blob);
                    if rc != ERROR_SUCCESS.0 || app_blob.is_null() {
                        if is_missing_app_path_error(rc) {
                            // Stale/deleted/unmounted paths from prior scans cannot execute or match ALE_APP_ID.
                            debug!(
                                "Skipping WFP filter '{}' for missing/unavailable path '{}' (0x{rc:08X})",
                                planned.name,
                                path
                            );
                        } else {
                            let msg = format!(
                                "FwpmGetAppIdFromFileName0 failed for '{}' (filter '{}'): 0x{rc:08X}",
                                path, planned.name
                            );
                            warn!("{msg}");
                            if planned.action == FilterActionKind::Block {
                                warnings.push(msg);
                            }
                        }
                        free_app_blobs(&mut app_blobs);
                        return Ok(());
                    }
                    app_blobs.push(app_blob);
                    let mut cond = FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_ALE_APP_ID,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_BYTE_BLOB_TYPE,
                            ..Default::default()
                        },
                    };
                    cond.conditionValue.Anonymous.byteBlob = app_blob;
                    cond_arr.push(cond);
                }
            }
        }

        let mut name_w = to_wide_null(&planned.name);
        let mut provider_key = NETLOCK_PROVIDER_KEY;

        for &layer in layers {
            let mut weight = FWP_VALUE0 {
                r#type: FWP_UINT8,
                ..Default::default()
            };
            weight.Anonymous.uint8 = planned.weight;

            let action_type = match planned.action {
                FilterActionKind::Permit => FWP_ACTION_PERMIT,
                FilterActionKind::Block => FWP_ACTION_BLOCK,
            };

            let filter = FWPM_FILTER0 {
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(name_w.as_mut_ptr()),
                    description: PWSTR::null(),
                },
                flags: FWPM_FILTER_FLAG_NONE,
                providerKey: &mut provider_key,
                layerKey: layer,
                subLayerKey: NETLOCK_SUBLAYER_KEY,
                weight,
                numFilterConditions: cond_arr.len() as u32,
                filterCondition: if cond_arr.is_empty() {
                    std::ptr::null_mut()
                } else {
                    cond_arr.as_mut_ptr()
                },
                action: FWPM_ACTION0 {
                    r#type: action_type,
                    ..Default::default()
                },
                ..Default::default()
            };

            let mut filter_id = 0u64;
            let rc = FwpmFilterAdd0(engine, &filter, None, Some(&mut filter_id));
            if rc != ERROR_SUCCESS.0 {
                free_app_blobs(&mut app_blobs);
                return Err(DomainError::Engine(format!(
                    "FwpmFilterAdd0 '{}' failed: 0x{rc:08X}",
                    planned.name
                )));
            }
            out_ids.push(filter_id);
        }

        free_app_blobs(&mut app_blobs);
        Ok(())
    }
}

unsafe fn free_app_blobs(blobs: &mut Vec<*mut FWP_BYTE_BLOB>) {
    for blob in blobs.drain(..) {
        if !blob.is_null() {
            let mut ptr = blob;
            FwpmFreeMemory0(&mut ptr as *mut _ as *mut *mut c_void);
        }
    }
}

fn is_missing_app_path_error(rc: u32) -> bool {
    rc == ERROR_FILE_NOT_FOUND.0
        || rc == ERROR_PATH_NOT_FOUND.0
        || rc == ERROR_INVALID_DRIVE.0
        || rc == ERROR_NOT_READY.0
        || rc == ERROR_BAD_NETPATH.0
        || rc == ERROR_BAD_NET_NAME.0
}

impl FirewallEngine for WfpFirewallEngine {
    fn apply_policy(
        &self,
        mode: FirewallMode,
        warp_dns_guard_enabled: bool,
        update_block_enabled: bool,
        quota_cut_active: bool,
        families: &[AppFamily],
        session_allow_exes: &[String],
        scoped_allow_exes: &[String],
    ) -> DomainResult<usize> {
        let self_exe = std::env::current_exe()
            .ok()
            .map(|p| p.to_string_lossy().into_owned());
        let mut plan = build_policy_plan(
            mode,
            warp_dns_guard_enabled,
            update_block_enabled,
            quota_cut_active,
            families,
            session_allow_exes,
            scoped_allow_exes,
            self_exe.as_deref(),
        );

        let mut st = self.state.lock();
        plan.extend(build_extra_policy_filters(
            mode,
            quota_cut_active,
            &st.custom_rules,
            st.telemetry_enabled,
            &st.telemetry_categories,
        ));
        let engine = match Self::ensure_session_locked(&mut st) {
            Ok(h) => h,
            Err(err) => {
                st.last_error = Some(err.to_string());
                return Err(err);
            }
        };

        unsafe {
            let rc_tx = FwpmTransactionBegin0(engine, 0);
            if rc_tx != ERROR_SUCCESS.0 {
                let err = format!("FwpmTransactionBegin0 failed: 0x{rc_tx:08X}");
                st.last_error = Some(err.clone());
                return Err(DomainError::Engine(err));
            }

            Self::purge_our_filters(engine, &st.active_filter_ids);
            let mut new_ids = Vec::with_capacity(plan.len() * 4);
            let mut warnings = Vec::new();
            for item in &plan {
                if let Err(err) = Self::add_planned_filter(engine, item, &mut new_ids, &mut warnings) {
                    let _ = FwpmTransactionAbort0(engine);
                    st.last_error = Some(err.to_string());
                    return Err(err);
                }
            }

            let rc_commit = FwpmTransactionCommit0(engine);
            if rc_commit != ERROR_SUCCESS.0 {
                let _ = FwpmTransactionAbort0(engine);
                let err = format!("FwpmTransactionCommit0 failed: 0x{rc_commit:08X}");
                st.last_error = Some(err.clone());
                return Err(DomainError::Engine(err));
            }

            st.active_filter_ids = new_ids;
            st.last_error = if warnings.is_empty() {
                None
            } else if warnings.len() <= 5 {
                Some(warnings.join("; "))
            } else {
                Some(format!(
                    "{}; (+{} more)",
                    warnings[..5].join("; "),
                    warnings.len() - 5
                ))
            };
            Ok(st.active_filter_ids.len())
        }
    }

    fn remove_all_filters(&self) -> DomainResult<()> {
        let mut st = self.state.lock();
        let Some(engine) = st.handle else {
            st.active_filter_ids.clear();
            return Ok(());
        };
        unsafe {
            let rc_tx = FwpmTransactionBegin0(engine, 0);
            if rc_tx != ERROR_SUCCESS.0 {
                let err = format!("FwpmTransactionBegin0 (remove_all) failed: 0x{rc_tx:08X}");
                st.last_error = Some(err.clone());
                return Err(DomainError::Engine(err));
            }
            Self::purge_our_filters(engine, &st.active_filter_ids);
            let rc_commit = FwpmTransactionCommit0(engine);
            if rc_commit != ERROR_SUCCESS.0 {
                let _ = FwpmTransactionAbort0(engine);
                let err = format!("FwpmTransactionCommit0 (remove_all) failed: 0x{rc_commit:08X}");
                st.last_error = Some(err.clone());
                return Err(DomainError::Engine(err));
            }
        }
        st.active_filter_ids.clear();
        st.last_error = None;
        Ok(())
    }

    fn status(&self) -> EngineStatus {
        let st = self.state.lock();
        EngineStatus {
            wfp_active: st.handle.is_some(),
            wfp_filter_count: st.active_filter_ids.len(),
            etw_active: false,
            windivert_status: Default::default(),
            elevated: self.elevated,
            service_running: true,
            service_installed: false,
            last_error: st.last_error.clone(),
        }
    }

    fn set_custom_rules(&self, rules: Vec<CustomRule>) {
        self.state.lock().custom_rules = rules;
    }

    fn set_telemetry_blocklist(
        &self,
        enabled: bool,
        categories: BTreeMap<String, TelemetryCategoryState>,
    ) {
        let mut st = self.state.lock();
        st.telemetry_enabled = enabled;
        st.telemetry_categories = categories;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use netlock_domain::{
        AppExecutable, AppGroupingReason, DiscoverySource, SpeedLimitRule, parent_folder,
        stable_app_id, stable_family_id,
    };

    fn test_family() -> AppFamily {
        let now = Utc::now();
        let app = r"C:\Apps\Browser\browser.exe";
        let child = r"C:\Apps\Browser\telemetry.exe";
        let fam_id = stable_family_id(Some("Browser Inc"), &parent_folder(app));
        let root_id = stable_app_id(app);
        AppFamily {
            id: fam_id.clone(),
            name: "Browser".into(),
            publisher: Some("Browser Inc".into()),
            publisher_verified: true,
            install_root: parent_folder(app),
            icon_base64: None,
            action: RuleAction::Allow,
            speed_limit: SpeedLimitRule::default(),
            executables: vec![
                AppExecutable {
                    id: root_id.clone(),
                    family_id: fam_id.clone(),
                    name: "browser.exe".into(),
                    exe_path: app.into(),
                    install_dir: parent_folder(app),
                    publisher: Some("Browser Inc".into()),
                    publisher_verified: true,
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
                    process_role: netlock_domain::ProcessRole::Application,
                    partial_guardrail_note: None,
                    network_capable: true,
                    first_seen_at: now,
                    last_seen_at: now,
                },
                AppExecutable {
                    id: stable_app_id(child),
                    family_id: fam_id,
                    name: "telemetry.exe".into(),
                    exe_path: child.into(),
                    install_dir: parent_folder(child),
                    publisher: Some("Browser Inc".into()),
                    publisher_verified: true,
                    product_name: None,
                    version: None,
                    icon_base64: None,
                    action: RuleAction::Block,
                    speed_limit: SpeedLimitRule::default(),
                    grouping_reason: AppGroupingReason::SameInstallFolder,
                    parent_exe_id: Some(root_id),
                    active_pids: vec![],
                    is_running: false,
                    is_system_critical: false,
                    is_windows_update_component: false,
                    discovery_source: DiscoverySource::ProgramFiles,
                    process_role: netlock_domain::ProcessRole::Helper,
                    partial_guardrail_note: None,
                    network_capable: true,
                    first_seen_at: now,
                    last_seen_at: now,
                },
            ],
            scoped_runtimes: vec![],
            is_system_group: false,
        }
    }

    #[test]
    fn paused_mode_emits_zero_filters() {
        let plan = build_policy_plan(
            FirewallMode::Paused,
            true,
            true,
            true,
            &[test_family()],
            &[],
            &[],
            None,
        );
        assert!(plan.is_empty());
    }

    #[test]
    fn guardrails_never_emit_bare_port_or_blanket_svchost_permits() {
        let plan = build_policy_plan(
            FirewallMode::WhitelistGuard,
            true,
            true,
            false,
            &[test_family()],
            &[],
            &[],
            None,
        );

        // No bare port-only permit rules exist (every port permit is paired with an AppExePath!)
        for f in &plan {
            if f.action == FilterActionKind::Permit {
                let has_port = f.conditions.iter().any(|c| {
                    matches!(
                        c,
                        FilterConditionSpec::RemotePort(_) | FilterConditionSpec::LocalPort(_)
                    )
                });
                if has_port {
                    assert!(
                        f.conditions
                            .iter()
                            .any(|c| matches!(c, FilterConditionSpec::AppExePath(_))),
                        "port guardrail '{}' must bind ALE_APP_ID",
                        f.name
                    );
                }
                // svchost.exe must NEVER be permitted without a port/IP constraint!
                let is_svchost = f.conditions.iter().any(|c| {
                    matches!(c, FilterConditionSpec::AppExePath(p) if p.to_ascii_lowercase().ends_with("svchost.exe"))
                });
                if is_svchost {
                    assert!(
                        has_port,
                        "svchost.exe filter '{}' must never be blanket-permitted without port constraint",
                        f.name
                    );
                }
            }
        }
    }

    #[test]
    fn whitelist_guard_orders_guardrails_blocks_and_catchall_weights() {
        let fam = test_family();
        let plan = build_policy_plan(
            FirewallMode::WhitelistGuard,
            true,
            false,
            false,
            &[fam],
            &[r"C:\Tools\curl.exe".into()],
            &[r"C:\Program Files\nodejs\node.exe".into()],
            Some(r"C:\Program Files\NetLock\netlock-service.exe"),
        );

        let loopback = plan
            .iter()
            .find(|f| f.conditions == vec![FilterConditionSpec::Loopback])
            .expect("loopback guardrail");
        assert_eq!(loopback.weight, 15);
        assert_eq!(loopback.action, FilterActionKind::Permit);

        let child_block = plan
            .iter()
            .find(|f| f.conditions == vec![FilterConditionSpec::AppExePath(r"C:\Apps\Browser\telemetry.exe".into())])
            .expect("explicit child block");
        assert_eq!(child_block.weight, 10);
        assert_eq!(child_block.action, FilterActionKind::Block);

        let parent_allow = plan
            .iter()
            .find(|f| f.conditions == vec![FilterConditionSpec::AppExePath(r"C:\Apps\Browser\browser.exe".into())])
            .expect("allowed parent");
        assert_eq!(parent_allow.weight, 8);
        assert_eq!(parent_allow.action, FilterActionKind::Permit);

        let scoped_rt = plan
            .iter()
            .find(|f| f.conditions == vec![FilterConditionSpec::AppExePath(r"C:\Program Files\nodejs\node.exe".into())])
            .expect("scoped runtime permit");
        assert_eq!(scoped_rt.weight, 9);
        assert_eq!(scoped_rt.action, FilterActionKind::Permit);

        let catchall = plan
            .iter()
            .find(|f| f.conditions.is_empty() && f.action == FilterActionKind::Block)
            .expect("whitelist catch-all block");
        assert_eq!(catchall.weight, 1);
    }

    #[test]
    fn quota_cut_blocks_regular_apps_and_skips_dead_warp_filters() {
        let fam = test_family();
        let plan = build_policy_plan(
            FirewallMode::WhitelistGuard,
            true,
            false,
            true,
            &[fam],
            &[],
            &[],
            None,
        );
        assert!(plan.iter().any(|f| f.weight == 13 && f.action == FilterActionKind::Block && f.conditions.is_empty()));
        assert!(plan.iter().any(|f| f.weight == 15 && f.action == FilterActionKind::Permit && f.conditions == vec![FilterConditionSpec::Loopback]));
        assert!(!plan.iter().any(|f| f.weight == 12));
        assert!(!plan.iter().any(|f| f.conditions == vec![FilterConditionSpec::AppExePath(r"C:\Apps\Browser\browser.exe".into())]));
    }

    #[test]
    fn session_and_scoped_permits_never_blanket_allow_svchost_or_wu() {
        let svchost = format!(r"{}\System32\svchost.exe", windows_root());
        let usoclient = format!(r"{}\System32\UsoClient.exe", windows_root());
        let plan = build_policy_plan(
            FirewallMode::WhitelistGuard,
            true,
            true,
            false,
            &[test_family()],
            &[svchost.clone(), usoclient.clone()],
            &[svchost, usoclient],
            None,
        );
        assert!(!plan.iter().any(|f| f.weight == 9));
    }

    #[test]
    fn fwp_byte_blob_type_constant_matches_windows_sdk() {
        assert_eq!(FWP_BYTE_BLOB_TYPE.0, 12);
    }
}
