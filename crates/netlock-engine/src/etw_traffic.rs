use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use chrono::Utc;
use crossbeam_channel::{Sender, bounded};
use netlock_domain::{
    ActiveNetworkInfo, AppFamily, AppTrafficStats, DEFAULT_UNKNOWN_NETWORK_PROFILE_ID,
    FirewallMode, NetworkProfile, TrafficMonitor, normalize_windows_path, parent_folder,
    stable_app_id, stable_family_id,
};
use once_cell::sync::OnceCell;
use parking_lot::RwLock;
use tracing::{info, warn};
use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6TABLE_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
    MIB_UDP6TABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
    EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, EnableTraceEx2, OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD,
    PROCESS_TRACE_MODE_REAL_TIME, ProcessTrace, StartTraceW,
    TRACE_LEVEL_INFORMATION, WNODE_FLAG_TRACED_GUID,
};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::{GUID, PCWSTR, PWSTR};

use crate::network_profiles::{enumerate_adapters, resolve_profile_for_adapter};
use crate::win_utils::{OwnedHandle, to_wide_null};

/// `Microsoft-Windows-Kernel-Network` ETW provider GUID.
const KERNEL_NETWORK_PROVIDER_GUID: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);
const SESSION_NAME: &str = "NetLockEtwNetworkSession";

#[derive(Debug, Clone)]
pub struct OutboundAttemptEvent {
    pub pid: u32,
    pub exe_path: String,
    pub remote_addr: String,
    pub remote_port: u16,
    pub protocol: String,
}

#[derive(Debug, Clone, Default)]
struct AppAccumulator {
    exe_path: String,
    family_id: String,
    upload_bytes_total: u64,
    download_bytes_total: u64,
    upload_bytes_active_network: u64,
    download_bytes_active_network: u64,
    prev_upload_bytes: u64,
    prev_download_bytes: u64,
    upload_bps: u64,
    download_bps: u64,
    active_connections: u32,
    blocked_attempt_bytes: u64,
}

#[derive(Debug, Clone, Default)]
struct NetSamplePrev {
    initial_in: u64,
    initial_out: u64,
    last_in: u64,
    last_out: u64,
}

struct SharedTrafficState {
    apps: RwLock<HashMap<String, AppAccumulator>>,
    networks: RwLock<Vec<ActiveNetworkInfo>>,
    profiles: RwLock<Vec<NetworkProfile>>,
    exe_to_family: RwLock<HashMap<String, String>>,
    enforcement_mode: RwLock<FirewallMode>,
    blocked_app_ids: RwLock<HashSet<String>>,
    active_scoped_runtime_exes: RwLock<HashSet<String>>,
    pid_cache: RwLock<HashMap<u32, String>>,
    net_prev: RwLock<HashMap<String, NetSamplePrev>>,
    etw_active: AtomicBool,
    attempt_tx: RwLock<Option<Sender<OutboundAttemptEvent>>>,
    seen_attempt_keys: RwLock<HashSet<String>>,
}

static GLOBAL_ETW_STATE: OnceCell<Arc<SharedTrafficState>> = OnceCell::new();

/// Resolves a live PID to a normalized executable path via `QueryFullProcessImageNameW`.
pub fn lookup_pid_exe_path(pid: u32) -> Option<String> {
    if pid == 0 || pid == 4 {
        return None;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let _guard = OwnedHandle(handle);
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        if QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
        .is_ok()
            && len > 0
        {
            let raw = String::from_utf16_lossy(&buf[..len as usize]);
            return Some(normalize_windows_path(&raw));
        }
    }
    None
}

/// Real-time ETW + IP Helper traffic and connection monitor.
pub struct SystemTrafficMonitor {
    state: Arc<SharedTrafficState>,
    stop_flag: Arc<AtomicBool>,
    etw_thread: Option<JoinHandle<()>>,
    sampler_thread: Option<JoinHandle<()>>,
}

impl Default for SystemTrafficMonitor {
    fn default() -> Self {
        Self::new(vec![NetworkProfile::default_unknown_policy()]).0
    }
}

impl Drop for SystemTrafficMonitor {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        stop_existing_etw_session();
        if let Some(h) = self.etw_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.sampler_thread.take() {
            let _ = h.join();
        }
    }
}

impl SystemTrafficMonitor {
    pub fn new(initial_profiles: Vec<NetworkProfile>) -> (Self, crossbeam_channel::Receiver<OutboundAttemptEvent>) {
        let (tx, rx) = bounded(512);
        let state = GLOBAL_ETW_STATE
            .get_or_init(|| {
                Arc::new(SharedTrafficState {
                    apps: RwLock::new(HashMap::new()),
                    networks: RwLock::new(Vec::new()),
                    profiles: RwLock::new(initial_profiles.clone()),
                    exe_to_family: RwLock::new(HashMap::new()),
                    enforcement_mode: RwLock::new(FirewallMode::WhitelistGuard),
                    blocked_app_ids: RwLock::new(HashSet::new()),
                    active_scoped_runtime_exes: RwLock::new(HashSet::new()),
                    pid_cache: RwLock::new(HashMap::new()),
                    net_prev: RwLock::new(HashMap::new()),
                    etw_active: AtomicBool::new(false),
                    attempt_tx: RwLock::new(None),
                    seen_attempt_keys: RwLock::new(HashSet::new()),
                })
            })
            .clone();

        *state.profiles.write() = initial_profiles;
        *state.attempt_tx.write() = Some(tx);
        refresh_network_snapshot(&state, 1.0);

        let stop_flag = Arc::new(AtomicBool::new(false));
        let etw_state = Arc::clone(&state);
        let etw_stop = Arc::clone(&stop_flag);
        let etw_thread = Some(thread::spawn(move || {
            run_etw_consumer(etw_state, etw_stop);
        }));

        let samp_state = Arc::clone(&state);
        let samp_stop = Arc::clone(&stop_flag);
        let sampler_thread = Some(thread::spawn(move || {
            run_sampler_loop(samp_state, samp_stop);
        }));

        (
            Self {
                state,
                stop_flag,
                etw_thread,
                sampler_thread,
            },
            rx,
        )
    }

    pub fn update_profiles(&self, profiles: Vec<NetworkProfile>) {
        *self.state.profiles.write() = profiles;
    }

    pub fn clear_attempt_dedup(&self) {
        self.state.seen_attempt_keys.write().clear();
    }

    /// Resets per-active-network counters when active adapter switches.
    pub fn reset_active_network_counters(&self) {
        let mut apps = self.state.apps.write();
        for acc in apps.values_mut() {
            acc.upload_bytes_active_network = 0;
            acc.download_bytes_active_network = 0;
        }
    }
}

impl TrafficMonitor for SystemTrafficMonitor {
    fn snapshot_apps(&self) -> Vec<AppTrafficStats> {
        let apps = self.state.apps.read();
        let mut out: Vec<AppTrafficStats> = apps
            .iter()
            .map(|(app_id, acc)| AppTrafficStats {
                app_id: app_id.clone(),
                exe_path: acc.exe_path.clone(),
                family_id: acc.family_id.clone(),
                upload_bps: acc.upload_bps,
                download_bps: acc.download_bps,
                upload_bytes_active_network: acc.upload_bytes_active_network,
                download_bytes_active_network: acc.download_bytes_active_network,
                upload_bytes_total: acc.upload_bytes_total,
                download_bytes_total: acc.download_bytes_total,
                active_connections: acc.active_connections,
                blocked_attempt_bytes: acc.blocked_attempt_bytes,
            })
            .collect();
        out.sort_by(|a, b| {
            (b.upload_bps + b.download_bps)
                .cmp(&(a.upload_bps + a.download_bps))
                .then_with(|| {
                    (b.upload_bytes_total + b.download_bytes_total)
                        .cmp(&(a.upload_bytes_total + a.download_bytes_total))
                })
        });
        out
    }

    fn snapshot_networks(&self) -> Vec<ActiveNetworkInfo> {
        self.state.networks.read().clone()
    }

    fn is_etw_active(&self) -> bool {
        self.state.etw_active.load(Ordering::Relaxed)
    }

    fn update_profiles(&self, profiles: Vec<NetworkProfile>) {
        *self.state.profiles.write() = profiles;
    }

    fn sync_known_families(&self, families: &[AppFamily]) {
        let mut fam_map = HashMap::new();
        let mut path_map = HashMap::new();
        for fam in families {
            for exe in &fam.executables {
                fam_map.insert(exe.id.clone(), fam.id.clone());
                path_map.insert(exe.id.clone(), exe.exe_path.clone());
            }
        }
        {
            let mut apps = self.state.apps.write();
            for (app_id, acc) in apps.iter_mut() {
                if let Some(fid) = fam_map.get(app_id) {
                    acc.family_id = fid.clone();
                }
                if acc.exe_path.is_empty() {
                    if let Some(path) = path_map.get(app_id) {
                        acc.exe_path = path.clone();
                    }
                }
            }
        }
        *self.state.exe_to_family.write() = fam_map;
    }

    fn seed_persisted_usage(&self, seeded: &[AppTrafficStats]) {
        apply_seeded_usage_to_state(&self.state, seeded);
    }

    fn sync_enforcement_state(
        &self,
        mode: FirewallMode,
        blocked_app_ids: HashSet<String>,
        active_scoped_runtime_exes: HashSet<String>,
    ) {
        *self.state.enforcement_mode.write() = mode;
        *self.state.blocked_app_ids.write() = blocked_app_ids;
        *self.state.active_scoped_runtime_exes.write() = active_scoped_runtime_exes
            .into_iter()
            .map(|p| normalize_windows_path(&p))
            .collect();
    }
}

fn is_immutable_guardrail_exe(norm_path: &str) -> bool {
    norm_path.ends_with(r"\svchost.exe")
        || norm_path.ends_with(r"\lsass.exe")
        || norm_path.ends_with(r"\mstsc.exe")
        || norm_path.ends_with(r"\warp-svc.exe")
        || norm_path.ends_with(r"\cloudflare warp.exe")
        || norm_path.ends_with(r"\netlock-service.exe")
        || norm_path.ends_with(r"\netlock.exe")
}

fn should_count_as_blocked_attempt(
    mode: FirewallMode,
    app_id: &str,
    norm_path: &str,
    blocked_app_ids: &HashSet<String>,
    active_scoped_runtime_exes: &HashSet<String>,
) -> bool {
    if mode == FirewallMode::Paused {
        return false;
    }
    if is_immutable_guardrail_exe(norm_path) || active_scoped_runtime_exes.contains(norm_path) {
        return false;
    }
    blocked_app_ids.contains(app_id)
}

fn resolve_family_id(state: &SharedTrafficState, app_id: &str, exe_path: &str) -> String {
    if let Some(fid) = state.exe_to_family.read().get(app_id) {
        return fid.clone();
    }
    let root = crate::app_discovery::canonical_install_root(&parent_folder(exe_path));
    stable_family_id(None, &root)
}

fn apply_seeded_usage_to_state(state: &SharedTrafficState, seeded: &[AppTrafficStats]) {
    if seeded.is_empty() {
        return;
    }
    let known_families = state.exe_to_family.read();
    let mut apps = state.apps.write();
    for s in seeded {
        if s.upload_bytes_total == 0 && s.download_bytes_total == 0 {
            continue;
        }
        let resolved_fam = if !s.family_id.is_empty() {
            s.family_id.clone()
        } else if let Some(fid) = known_families.get(&s.app_id) {
            fid.clone()
        } else if !s.exe_path.is_empty() {
            let root = crate::app_discovery::canonical_install_root(&parent_folder(&s.exe_path));
            stable_family_id(None, &root)
        } else {
            String::new()
        };

        match apps.get_mut(&s.app_id) {
            Some(acc) => {
                if acc.exe_path.is_empty() && !s.exe_path.is_empty() {
                    acc.exe_path = s.exe_path.clone();
                }
                if acc.family_id.is_empty() && !resolved_fam.is_empty() {
                    acc.family_id = resolved_fam;
                }
                acc.upload_bytes_total = acc.upload_bytes_total.saturating_add(s.upload_bytes_total);
                acc.download_bytes_total = acc.download_bytes_total.saturating_add(s.download_bytes_total);
                acc.upload_bytes_active_network = acc
                    .upload_bytes_active_network
                    .saturating_add(s.upload_bytes_active_network);
                acc.download_bytes_active_network = acc
                    .download_bytes_active_network
                    .saturating_add(s.download_bytes_active_network);
                // Initialize prev_* alongside totals so live rates remain 0 B/s without a startup spike.
                acc.prev_upload_bytes = acc.prev_upload_bytes.saturating_add(s.upload_bytes_total);
                acc.prev_download_bytes = acc.prev_download_bytes.saturating_add(s.download_bytes_total);
            }
            None => {
                apps.insert(
                    s.app_id.clone(),
                    AppAccumulator {
                        exe_path: s.exe_path.clone(),
                        family_id: resolved_fam,
                        upload_bytes_total: s.upload_bytes_total,
                        download_bytes_total: s.download_bytes_total,
                        upload_bytes_active_network: s.upload_bytes_active_network,
                        download_bytes_active_network: s.download_bytes_active_network,
                        prev_upload_bytes: s.upload_bytes_total,
                        prev_download_bytes: s.download_bytes_total,
                        ..Default::default()
                    },
                );
            }
        }
    }
}

fn refresh_network_snapshot(state: &SharedTrafficState, elapsed_secs: f64) {
    let adapters = enumerate_adapters();
    let profiles = state.profiles.read().clone();
    let mut prev_map = state.net_prev.write();
    let mut net_infos = Vec::with_capacity(adapters.len());

    for ad in adapters {
        let entry = prev_map.entry(ad.adapter_guid.clone()).or_insert_with(|| NetSamplePrev {
            initial_in: ad.in_octets,
            initial_out: ad.out_octets,
            last_in: ad.in_octets,
            last_out: ad.out_octets,
        });
        let dl_delta = ad.in_octets.saturating_sub(entry.last_in);
        let ul_delta = ad.out_octets.saturating_sub(entry.last_out);
        entry.last_in = ad.in_octets;
        entry.last_out = ad.out_octets;

        let mut info = ActiveNetworkInfo {
            adapter_guid: ad.adapter_guid,
            interface_name: ad.interface_name,
            friendly_name: ad.friendly_name,
            ssid: ad.ssid,
            kind: ad.kind,
            is_connected: ad.is_connected,
            is_vpn_or_warp: ad.is_vpn_or_warp,
            ipv4_addresses: ad.ipv4_addresses,
            ipv6_addresses: ad.ipv6_addresses,
            assigned_profile_id: DEFAULT_UNKNOWN_NETWORK_PROFILE_ID.to_string(),
            assigned_profile_name: "Default Policy".to_string(),
            upload_bps: ((ul_delta as f64) / elapsed_secs) as u64,
            download_bps: ((dl_delta as f64) / elapsed_secs) as u64,
            upload_bytes_session: ad.out_octets.saturating_sub(entry.initial_out),
            download_bytes_session: ad.in_octets.saturating_sub(entry.initial_in),
        };
        if let Some(p) = resolve_profile_for_adapter(&info, &profiles) {
            info.assigned_profile_id = p.id.clone();
            info.assigned_profile_name = p.name.clone();
        }
        net_infos.push(info);
    }
    drop(prev_map);
    net_infos.sort_by(|a, b| {
        crate::network_profiles::adapter_priority_score(b)
            .cmp(&crate::network_profiles::adapter_priority_score(a))
            .then_with(|| a.friendly_name.cmp(&b.friendly_name))
    });
    *state.networks.write() = net_infos;
}

fn recompute_live_rates(
    state: &SharedTrafficState,
    conn_counts: HashMap<String, u32>,
    elapsed_secs: f64,
) {
    let mut apps = state.apps.write();
    for acc in apps.values_mut() {
        acc.active_connections = 0;
    }
    for (exe_path, count) in conn_counts {
        let app_id = stable_app_id(&exe_path);
        let resolved_fam = resolve_family_id(state, &app_id, &exe_path);
        let acc = apps.entry(app_id).or_insert_with(|| AppAccumulator {
            exe_path: exe_path.clone(),
            family_id: resolved_fam.clone(),
            ..Default::default()
        });
        if acc.exe_path.is_empty() {
            acc.exe_path = exe_path;
        }
        if acc.family_id.is_empty() {
            acc.family_id = resolved_fam;
        }
        acc.active_connections = count;
    }
    for acc in apps.values_mut() {
        let ul_delta = acc.upload_bytes_total.saturating_sub(acc.prev_upload_bytes);
        let dl_delta = acc.download_bytes_total.saturating_sub(acc.prev_download_bytes);
        acc.prev_upload_bytes = acc.upload_bytes_total;
        acc.prev_download_bytes = acc.download_bytes_total;
        acc.upload_bps = ((ul_delta as f64) / elapsed_secs) as u64;
        acc.download_bps = ((dl_delta as f64) / elapsed_secs) as u64;
    }
}

fn run_sampler_loop(state: Arc<SharedTrafficState>, stop_flag: Arc<AtomicBool>) {
    let mut last_tick = Instant::now();
    let mut last_pid_prune = Instant::now();

    while !stop_flag.load(Ordering::Relaxed) {
        let now = Instant::now();
        let elapsed_secs = now.duration_since(last_tick).as_secs_f64().max(0.2);
        last_tick = now;

        // 1. Sample network adapters + MIB octet deltas
        refresh_network_snapshot(&state, elapsed_secs);

        // 2. Sample active connections per PID and detect new outbound connections
        let (conn_counts, attempts) = sample_active_sockets(&state);
        if let Some(tx) = state.attempt_tx.read().as_ref() {
            for attempt in attempts {
                let key = format!("{}|{}", attempt.exe_path, attempt.remote_addr);
                let is_new = state.seen_attempt_keys.write().insert(key);
                if is_new {
                    let _ = tx.try_send(attempt);
                }
            }
        }

        // 3. Recompute per-app live B/s rates + active connection counts
        recompute_live_rates(&state, conn_counts, elapsed_secs);

        if now.duration_since(last_pid_prune) > Duration::from_secs(60) {
            state.pid_cache.write().clear();
            last_pid_prune = now;
        }

        thread::sleep(Duration::from_secs(1));
    }
}

fn resolve_exe_cached(state: &SharedTrafficState, pid: u32) -> Option<String> {
    if pid <= 4 {
        return None;
    }
    if let Some(cached) = state.pid_cache.read().get(&pid) {
        return Some(cached.clone());
    }
    let resolved = lookup_pid_exe_path(pid)?;
    state.pid_cache.write().insert(pid, resolved.clone());
    Some(resolved)
}

fn is_noise_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_link_local() || ip.is_multicast() || ip.is_broadcast()
}

fn is_noise_ipv6(ip: Ipv6Addr) -> bool {
    let is_link_local = (ip.segments()[0] & 0xffc0) == 0xfe80;
    ip.is_loopback()
        || is_link_local
        || ip.is_multicast()
        || ip.to_ipv4_mapped().is_some_and(is_noise_ipv4)
}

fn is_loopback_v6(ip: Ipv6Addr) -> bool {
    ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
}

fn sample_active_sockets(state: &SharedTrafficState) -> (HashMap<String, u32>, Vec<OutboundAttemptEvent>) {
    let mut counts: HashMap<String, u32> = HashMap::new();
    let mut attempts = Vec::new();
    let mut seen_exes = HashSet::new();

    unsafe {
        let mut sz = 0u32;
        let _ = GetExtendedTcpTable(None, &mut sz, false, AF_INET.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0);
        if sz > 0 {
            let mut buf = vec![0u8; sz as usize];
            if GetExtendedTcpTable(
                Some(buf.as_mut_ptr().cast()),
                &mut sz,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            ) == 0
            {
                let table = &*(buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>());
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
                for row in rows {
                    let local_ip = Ipv4Addr::from(row.dwLocalAddr.to_be());
                    let remote_ip = Ipv4Addr::from(row.dwRemoteAddr.to_be());
                    if local_ip.is_loopback() || remote_ip.is_loopback() {
                        continue;
                    }
                    if let Some(exe) = resolve_exe_cached(state, row.dwOwningPid) {
                        *counts.entry(exe.clone()).or_insert(0) += 1;
                        let remote_port = u16::from_be(row.dwRemotePort as u16);
                        if !remote_ip.is_unspecified()
                            && remote_port > 0
                            && seen_exes.insert(exe.clone())
                        {
                            attempts.push(OutboundAttemptEvent {
                                pid: row.dwOwningPid,
                                exe_path: exe,
                                remote_addr: remote_ip.to_string(),
                                remote_port,
                                protocol: "TCP".into(),
                            });
                        }
                    }
                }
            }
        }

        let mut sz_u = 0u32;
        let _ = GetExtendedUdpTable(None, &mut sz_u, false, AF_INET.0 as u32, UDP_TABLE_OWNER_PID, 0);
        if sz_u > 0 {
            let mut buf = vec![0u8; sz_u as usize];
            if GetExtendedUdpTable(
                Some(buf.as_mut_ptr().cast()),
                &mut sz_u,
                false,
                AF_INET.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            ) == 0
            {
                let table = &*(buf.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>());
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
                for row in rows {
                    let local_ip = Ipv4Addr::from(row.dwLocalAddr.to_be());
                    if local_ip.is_loopback() {
                        continue;
                    }
                    if let Some(exe) = resolve_exe_cached(state, row.dwOwningPid) {
                        *counts.entry(exe).or_insert(0) += 1;
                    }
                }
            }
        }

        // IPv6 TCP connections
        let mut sz6 = 0u32;
        let _ = GetExtendedTcpTable(None, &mut sz6, false, AF_INET6.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0);
        if sz6 > 0 {
            let mut buf = vec![0u8; sz6 as usize];
            if GetExtendedTcpTable(
                Some(buf.as_mut_ptr().cast()),
                &mut sz6,
                false,
                AF_INET6.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            ) == 0
            {
                let table = &*(buf.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>());
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
                for row in rows {
                    let local_ip = Ipv6Addr::from(row.ucLocalAddr);
                    let remote_ip = Ipv6Addr::from(row.ucRemoteAddr);
                    if is_loopback_v6(local_ip) || is_loopback_v6(remote_ip) {
                        continue;
                    }
                    if let Some(exe) = resolve_exe_cached(state, row.dwOwningPid) {
                        *counts.entry(exe.clone()).or_insert(0) += 1;
                        let remote_port = u16::from_be(row.dwRemotePort as u16);
                        if !remote_ip.is_unspecified()
                            && remote_port > 0
                            && seen_exes.insert(exe.clone())
                        {
                            attempts.push(OutboundAttemptEvent {
                                pid: row.dwOwningPid,
                                exe_path: exe,
                                remote_addr: remote_ip.to_string(),
                                remote_port,
                                protocol: "TCPv6".into(),
                            });
                        }
                    }
                }
            }
        }

        // IPv6 UDP sockets
        let mut sz_u6 = 0u32;
        let _ = GetExtendedUdpTable(None, &mut sz_u6, false, AF_INET6.0 as u32, UDP_TABLE_OWNER_PID, 0);
        if sz_u6 > 0 {
            let mut buf = vec![0u8; sz_u6 as usize];
            if GetExtendedUdpTable(
                Some(buf.as_mut_ptr().cast()),
                &mut sz_u6,
                false,
                AF_INET6.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            ) == 0
            {
                let table = &*(buf.as_ptr().cast::<MIB_UDP6TABLE_OWNER_PID>());
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
                for row in rows {
                    let local_ip = Ipv6Addr::from(row.ucLocalAddr);
                    if is_loopback_v6(local_ip) {
                        continue;
                    }
                    if let Some(exe) = resolve_exe_cached(state, row.dwOwningPid) {
                        *counts.entry(exe).or_insert(0) += 1;
                    }
                }
            }
        }
    }

    (counts, attempts)
}

/// Captures active non-loopback TCP/UDP owning PIDs for transient-process exceptions.
pub fn active_socket_pids() -> HashSet<u32> {
    let mut pids = HashSet::new();
    unsafe {
        let mut sz = 0u32;
        let _ = GetExtendedTcpTable(None, &mut sz, false, AF_INET.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0);
        if sz > 0 {
            let mut buf = vec![0u8; sz as usize];
            if GetExtendedTcpTable(
                Some(buf.as_mut_ptr().cast()),
                &mut sz,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            ) == 0
            {
                let table = &*(buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>());
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
                for row in rows {
                    let local_ip = Ipv4Addr::from(row.dwLocalAddr.to_be());
                    let remote_ip = Ipv4Addr::from(row.dwRemoteAddr.to_be());
                    if !local_ip.is_loopback() && !remote_ip.is_loopback() && !remote_ip.is_unspecified() {
                        pids.insert(row.dwOwningPid);
                    }
                }
            }
        }

        let mut sz6 = 0u32;
        let _ = GetExtendedTcpTable(None, &mut sz6, false, AF_INET6.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0);
        if sz6 > 0 {
            let mut buf = vec![0u8; sz6 as usize];
            if GetExtendedTcpTable(
                Some(buf.as_mut_ptr().cast()),
                &mut sz6,
                false,
                AF_INET6.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            ) == 0
            {
                let table = &*(buf.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>());
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
                for row in rows {
                    let local_ip = Ipv6Addr::from(row.ucLocalAddr);
                    let remote_ip = Ipv6Addr::from(row.ucRemoteAddr);
                    if !is_loopback_v6(local_ip) && !is_loopback_v6(remote_ip) && !remote_ip.is_unspecified() {
                        pids.insert(row.dwOwningPid);
                    }
                }
            }
        }
    }
    pids
}

fn build_etw_properties_buffer(session_name_wide: &[u16]) -> Vec<u8> {
    let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
    let name_bytes = session_name_wide.len() * 2;
    let total = props_size + name_bytes + 64;
    let mut buf = vec![0u8; total];
    unsafe {
        let props = &mut *(buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>());
        props.Wnode.BufferSize = total as u32;
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props.Wnode.ClientContext = 1; // QPC
        props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        props.BufferSize = 64;
        props.MinimumBuffers = 4;
        props.MaximumBuffers = 16;
        props.FlushTimer = 1;
        props.LoggerNameOffset = props_size as u32;
        std::ptr::copy_nonoverlapping(
            session_name_wide.as_ptr().cast::<u8>(),
            buf.as_mut_ptr().add(props_size),
            name_bytes,
        );
    }
    buf
}

fn stop_existing_etw_session() {
    let name_w = to_wide_null(SESSION_NAME);
    let mut props = build_etw_properties_buffer(&name_w);
    unsafe {
        let _ = ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PCWSTR(name_w.as_ptr()),
            props.as_mut_ptr().cast(),
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}

fn run_etw_consumer(state: Arc<SharedTrafficState>, stop_flag: Arc<AtomicBool>) {
    stop_existing_etw_session();
    let name_w = to_wide_null(SESSION_NAME);
    let mut props_buf = build_etw_properties_buffer(&name_w);
    let mut session_handle = CONTROLTRACE_HANDLE::default();

    let start_rc = unsafe {
        StartTraceW(
            &mut session_handle,
            PCWSTR(name_w.as_ptr()),
            props_buf.as_mut_ptr().cast(),
        )
    };
    if start_rc != ERROR_SUCCESS && start_rc != ERROR_ALREADY_EXISTS {
        warn!(
            "ETW StartTraceW unavailable (requires Admin/LocalSystem, falling back to IPHelper sampling): {:?}",
            start_rc
        );
        state.etw_active.store(false, Ordering::Relaxed);
        return;
    }

    // KERNEL_NETWORK_KEYWORD_IPV4 (0x10) | KERNEL_NETWORK_KEYWORD_IPV6 (0x20)
    const KERNEL_NETWORK_KEYWORDS_V4_V6: u64 = 0x30;
    let enable_rc = unsafe {
        EnableTraceEx2(
            session_handle,
            &KERNEL_NETWORK_PROVIDER_GUID,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
            TRACE_LEVEL_INFORMATION as u8,
            KERNEL_NETWORK_KEYWORDS_V4_V6,
            0,
            0,
            None,
        )
    };
    if enable_rc != ERROR_SUCCESS {
        warn!("ETW EnableTraceEx2 failed ({enable_rc:?}); closing trace session");
        stop_existing_etw_session();
        state.etw_active.store(false, Ordering::Relaxed);
        return;
    }

    let mut logger_name = name_w.clone();
    let mut logfile = EVENT_TRACE_LOGFILEW {
        LoggerName: PWSTR(logger_name.as_mut_ptr()),
        ..Default::default()
    };
    logfile.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.Anonymous2.EventRecordCallback = Some(on_etw_event_record);

    let trace_handle = unsafe { OpenTraceW(&mut logfile) };
    if trace_handle.Value == u64::MAX {
        warn!("ETW OpenTraceW failed");
        stop_existing_etw_session();
        state.etw_active.store(false, Ordering::Relaxed);
        return;
    }

    state.etw_active.store(true, Ordering::Relaxed);
    info!("ETW Microsoft-Windows-Kernel-Network consumer active");

    let handles = [trace_handle];
    let _ = unsafe { ProcessTrace(&handles, None, None) };

    state.etw_active.store(false, Ordering::Relaxed);
    unsafe {
        let _ = CloseTrace(trace_handle);
    }
    if !stop_flag.load(Ordering::Relaxed) {
        stop_existing_etw_session();
    }
}

/// Parses `Microsoft-Windows-Kernel-Network` TCP/UDP Send & Recv events cleanly.
///
/// Verified against `wevtutil gp Microsoft-Windows-Kernel-Network /ge:true /format:xml`:
/// - Event IDs `10` (TCPv4 Send), `26` (TCPv6 Send), `42` (UDPv4 Send), `58` (UDPv6 Send) -> Opcodes `10` / `42`
/// - Event IDs `11` (TCPv4 Recv), `27` (TCPv6 Recv), `43` (UDPv4 Recv), `59` (UDPv6 Recv) -> Opcodes `11` / `43`
/// - Control events (`12` Connect, `13` Disconnect, etc.) are explicitly ignored.
pub fn parse_kernel_network_event(
    event_id: u16,
    opcode: u8,
    header_pid: u32,
    user_data: &[u8],
) -> Option<(u32, u64, bool)> {
    let (is_outbound, is_v6) = match (event_id, opcode) {
        (10 | 42, 10 | 42) if matches!((event_id, opcode), (10, 10) | (42, 42)) => (true, false),
        (11 | 43, 11 | 43) if matches!((event_id, opcode), (11, 11) | (43, 43)) => (false, false),
        (26 | 58, 10 | 42) if matches!((event_id, opcode), (26, 10) | (58, 42)) => (true, true),
        (27 | 59, 11 | 43) if matches!((event_id, opcode), (27, 11) | (59, 43)) => (false, true),
        _ => return None,
    };

    if is_v6 {
        if user_data.len() < 40 {
            return None;
        }
        let daddr_bytes: [u8; 16] = user_data[8..24].try_into().ok()?;
        let saddr_bytes: [u8; 16] = user_data[24..40].try_into().ok()?;
        let daddr = Ipv6Addr::from(daddr_bytes);
        let saddr = Ipv6Addr::from(saddr_bytes);
        if is_noise_ipv6(daddr) || is_noise_ipv6(saddr) || daddr == saddr {
            return None;
        }
    } else {
        if user_data.len() < 16 {
            return None;
        }
        let daddr = Ipv4Addr::new(user_data[8], user_data[9], user_data[10], user_data[11]);
        let saddr = Ipv4Addr::new(user_data[12], user_data[13], user_data[14], user_data[15]);
        if is_noise_ipv4(daddr)
            || is_noise_ipv4(saddr)
            || (daddr.is_unspecified() && saddr.is_loopback())
            || daddr == saddr
        {
            return None;
        }
    }

    let pid_from_payload = u32::from_le_bytes([user_data[0], user_data[1], user_data[2], user_data[3]]);
    let size = u32::from_le_bytes([user_data[4], user_data[5], user_data[6], user_data[7]]) as u64;
    let pid = if pid_from_payload != 0 && pid_from_payload != u32::MAX {
        pid_from_payload
    } else {
        header_pid
    };
    if pid <= 4 || size == 0 {
        return None;
    }
    Some((pid, size, is_outbound))
}

unsafe extern "system" fn on_etw_event_record(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    let rec = &*record;
    if rec.EventHeader.ProviderId != KERNEL_NETWORK_PROVIDER_GUID {
        return;
    }
    let len = rec.UserDataLength as usize;
    if rec.UserData.is_null() || len < 16 {
        return;
    }
    let user_data = std::slice::from_raw_parts(rec.UserData.cast::<u8>(), len);
    let event_id = rec.EventHeader.EventDescriptor.Id;
    let opcode = rec.EventHeader.EventDescriptor.Opcode;
    let header_pid = rec.EventHeader.ProcessId;

    let Some((pid, bytes, is_outbound)) = parse_kernel_network_event(event_id, opcode, header_pid, user_data) else {
        return;
    };
    let Some(state) = GLOBAL_ETW_STATE.get() else {
        return;
    };
    let Some(exe_path) = resolve_exe_cached(state, pid) else {
        return;
    };

    let app_id = stable_app_id(&exe_path);
    let norm_path = normalize_windows_path(&exe_path);
    let resolved_fam = resolve_family_id(state, &app_id, &exe_path);
    let mode = *state.enforcement_mode.read();
    let is_blocked_attempt = {
        let blocked = state.blocked_app_ids.read();
        let scoped = state.active_scoped_runtime_exes.read();
        should_count_as_blocked_attempt(mode, &app_id, &norm_path, &blocked, &scoped)
    };

    let mut apps = state.apps.write();
    let acc = apps.entry(app_id).or_insert_with(|| AppAccumulator {
        exe_path: exe_path.clone(),
        family_id: resolved_fam.clone(),
        ..Default::default()
    });
    if acc.exe_path.is_empty() {
        acc.exe_path = exe_path;
    }
    if acc.family_id.is_empty() {
        acc.family_id = resolved_fam;
    }
    if is_blocked_attempt {
        acc.blocked_attempt_bytes = acc.blocked_attempt_bytes.saturating_add(bytes);
    } else if is_outbound {
        acc.upload_bytes_total = acc.upload_bytes_total.saturating_add(bytes);
        acc.upload_bytes_active_network = acc.upload_bytes_active_network.saturating_add(bytes);
    } else {
        acc.download_bytes_total = acc.download_bytes_total.saturating_add(bytes);
        acc.download_bytes_active_network = acc.download_bytes_active_network.saturating_add(bytes);
    }
    let _ = Utc::now();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_v4_payload(pid: u32, size: u32, daddr: Ipv4Addr, saddr: Ipv4Addr) -> [u8; 16] {
        let mut payload = [0u8; 16];
        payload[0..4].copy_from_slice(&pid.to_le_bytes());
        payload[4..8].copy_from_slice(&size.to_le_bytes());
        payload[8..12].copy_from_slice(&daddr.octets());
        payload[12..16].copy_from_slice(&saddr.octets());
        payload
    }

    fn mk_v6_payload(pid: u32, size: u32, daddr: Ipv6Addr, saddr: Ipv6Addr) -> [u8; 40] {
        let mut payload = [0u8; 40];
        payload[0..4].copy_from_slice(&pid.to_le_bytes());
        payload[4..8].copy_from_slice(&size.to_le_bytes());
        payload[8..24].copy_from_slice(&daddr.octets());
        payload[24..40].copy_from_slice(&saddr.octets());
        payload
    }

    #[test]
    fn parses_kernel_network_send_and_recv_and_excludes_loopback() {
        let public_v4 = mk_v4_payload(4242, 1460, Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(192, 168, 1, 10));
        let public_v6 = mk_v6_payload(
            4242,
            1460,
            "2606:4700:4700::1111".parse().unwrap(),
            "2001:db8::10".parse().unwrap(),
        );

        // TCPv4 Send (id=10, opcode=10) & UDPv4 Send (id=42, opcode=42)
        let (pid, sz, outbound) = parse_kernel_network_event(10, 10, 0, &public_v4).expect("tcp v4 send");
        assert_eq!((pid, sz, outbound), (4242, 1460, true));
        assert_eq!(parse_kernel_network_event(42, 42, 0, &public_v4), Some((4242, 1460, true)));

        // TCPv6 Recv (id=27, opcode=11) & UDPv6 Recv (id=59, opcode=43)
        assert_eq!(parse_kernel_network_event(27, 11, 0, &public_v6), Some((4242, 1460, false)));
        assert_eq!(parse_kernel_network_event(59, 43, 0, &public_v6), Some((4242, 1460, false)));

        // Loopback IPv4 (127.0.0.1) & self-traffic MUST be excluded
        let lo_v4_dst = mk_v4_payload(4242, 8192, Ipv4Addr::LOCALHOST, Ipv4Addr::new(192, 168, 1, 10));
        let lo_v4_src = mk_v4_payload(4242, 8192, Ipv4Addr::new(192, 168, 1, 10), Ipv4Addr::LOCALHOST);
        let lo_v4_both = mk_v4_payload(4242, 8192, Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST);
        assert!(parse_kernel_network_event(10, 10, 0, &lo_v4_dst).is_none());
        assert!(parse_kernel_network_event(11, 11, 0, &lo_v4_src).is_none());
        assert!(parse_kernel_network_event(42, 42, 0, &lo_v4_both).is_none());

        // Loopback IPv6 (::1 and ::ffff:127.0.0.1) MUST be excluded
        let lo_v6 = mk_v6_payload(
            4242,
            8192,
            Ipv6Addr::LOCALHOST,
            "2001:db8::10".parse().unwrap(),
        );
        let mapped_lo_v6 = mk_v6_payload(
            4242,
            8192,
            "::ffff:127.0.0.1".parse().unwrap(),
            "2001:db8::10".parse().unwrap(),
        );
        assert!(parse_kernel_network_event(26, 10, 0, &lo_v6).is_none());
        assert!(parse_kernel_network_event(59, 43, 0, &mapped_lo_v6).is_none());

        // Control events (id=12 Connect, id=13 Disconnect) & truncated payloads must be ignored
        assert!(parse_kernel_network_event(12, 12, 0, &public_v4).is_none());
        assert!(parse_kernel_network_event(13, 13, 0, &public_v4).is_none());
        assert!(parse_kernel_network_event(10, 10, 0, &[0u8; 12]).is_none());
        assert!(parse_kernel_network_event(27, 11, 0, &public_v4).is_none());

        // Link-local (169.254.*, fe80::*), Multicast (224.*, ff02::*), Broadcast (255.255.255.255) must be ignored
        let ll_v4 = mk_v4_payload(4242, 512, Ipv4Addr::new(169, 254, 1, 2), Ipv4Addr::new(192, 168, 1, 10));
        let mc_v4 = mk_v4_payload(4242, 512, Ipv4Addr::new(239, 255, 255, 250), Ipv4Addr::new(192, 168, 1, 10));
        let bc_v4 = mk_v4_payload(4242, 512, Ipv4Addr::BROADCAST, Ipv4Addr::new(192, 168, 1, 10));
        let ll_v6 = mk_v6_payload(4242, 512, "fe80::1".parse().unwrap(), "2001:db8::10".parse().unwrap());
        let mc_v6 = mk_v6_payload(4242, 512, "ff02::fb".parse().unwrap(), "2001:db8::10".parse().unwrap());
        assert!(parse_kernel_network_event(42, 42, 0, &ll_v4).is_none());
        assert!(parse_kernel_network_event(42, 42, 0, &mc_v4).is_none());
        assert!(parse_kernel_network_event(42, 42, 0, &bc_v4).is_none());
        assert!(parse_kernel_network_event(58, 42, 0, &ll_v6).is_none());
        assert!(parse_kernel_network_event(58, 42, 0, &mc_v6).is_none());
    }

    #[test]
    fn blocked_attempt_tracking_separates_blocked_exes_and_scoped_runtimes() {
        let mut blocked = HashSet::new();
        let node = r"c:\program files\nodejs\node.exe";
        let curl = r"c:\tools\curl.exe";
        blocked.insert(stable_app_id(node));
        blocked.insert(stable_app_id(curl));

        let mut scoped = HashSet::new();
        scoped.insert(node.to_string());

        assert!(should_count_as_blocked_attempt(
            FirewallMode::WhitelistGuard,
            &stable_app_id(curl),
            curl,
            &blocked,
            &scoped
        ));
        assert!(!should_count_as_blocked_attempt(
            FirewallMode::WhitelistGuard,
            &stable_app_id(node),
            node,
            &blocked,
            &scoped
        ));
        assert!(!should_count_as_blocked_attempt(
            FirewallMode::WhitelistGuard,
            &stable_app_id(r"c:\windows\system32\svchost.exe"),
            r"c:\windows\system32\svchost.exe",
            &blocked,
            &scoped
        ));
        assert!(!should_count_as_blocked_attempt(
            FirewallMode::Paused,
            &stable_app_id(curl),
            curl,
            &blocked,
            &scoped
        ));
    }

    #[test]
    fn seed_persisted_usage_preserves_totals_without_live_rate_spike() {
        let state = SharedTrafficState {
            apps: RwLock::new(HashMap::new()),
            networks: RwLock::new(Vec::new()),
            profiles: RwLock::new(Vec::new()),
            exe_to_family: RwLock::new(HashMap::new()),
            enforcement_mode: RwLock::new(FirewallMode::WhitelistGuard),
            blocked_app_ids: RwLock::new(HashSet::new()),
            active_scoped_runtime_exes: RwLock::new(HashSet::new()),
            pid_cache: RwLock::new(HashMap::new()),
            net_prev: RwLock::new(HashMap::new()),
            etw_active: AtomicBool::new(false),
            attempt_tx: RwLock::new(None),
            seen_attempt_keys: RwLock::new(HashSet::new()),
        };

        let exe_path = r"c:\program files\demo\app.exe";
        let app_id = stable_app_id(exe_path);
        apply_seeded_usage_to_state(
            &state,
            &[AppTrafficStats {
                app_id: app_id.clone(),
                exe_path: exe_path.into(),
                family_id: "fam_demo".into(),
                upload_bps: 999,
                download_bps: 999,
                upload_bytes_active_network: 4_000,
                download_bytes_active_network: 40_000,
                upload_bytes_total: 10_000,
                download_bytes_total: 90_000,
                active_connections: 0,
                blocked_attempt_bytes: 0,
            }],
        );

        // Tick 1 with zero new traffic must compute 0 B/s rate despite 100 KB seeded totals
        recompute_live_rates(&state, HashMap::new(), 1.0);
        {
            let apps = state.apps.read();
            let acc = apps.get(&app_id).expect("seeded app present");
            assert_eq!(acc.upload_bytes_total, 10_000);
            assert_eq!(acc.download_bytes_total, 90_000);
            assert_eq!(acc.upload_bytes_active_network, 4_000);
            assert_eq!(acc.download_bytes_active_network, 40_000);
            assert_eq!(acc.upload_bps, 0);
            assert_eq!(acc.download_bps, 0);
        }

        // Subsequent live traffic delta must appear cleanly in both totals and rates
        {
            let mut apps = state.apps.write();
            let acc = apps.get_mut(&app_id).unwrap();
            acc.upload_bytes_total += 512;
            acc.download_bytes_total += 2_048;
        }
        recompute_live_rates(&state, HashMap::new(), 1.0);
        let apps = state.apps.read();
        let acc = apps.get(&app_id).unwrap();
        assert_eq!(acc.upload_bytes_total, 10_512);
        assert_eq!(acc.download_bytes_total, 92_048);
        assert_eq!(acc.upload_bps, 512);
        assert_eq!(acc.download_bps, 2_048);
    }
}
