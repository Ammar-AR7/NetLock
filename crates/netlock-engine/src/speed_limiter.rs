use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::ffi::{CString, c_char, c_void};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use netlock_domain::{
    AppFamily, DomainResult, RuleAction, SpeedLimiter, TrafficPriority, WinDivertStatus,
    normalize_windows_path,
};
use parking_lot::{Condvar, Mutex, RwLock};
use tracing::{info, warn};
use windows::Win32::Foundation::{FreeLibrary, HMODULE, INVALID_HANDLE_VALUE};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6TABLE_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
    MIB_UDP6TABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::core::{PCSTR, PCWSTR};

use crate::etw_traffic::lookup_pid_exe_path;
use crate::win_utils::to_wide_null;

const WINDIVERT_SHUTDOWN_BOTH: i32 = 3;
const MAX_QUEUED_PACKETS: usize = 2048;

/// Pure token bucket rate limiter in bytes/sec with burst ceiling.
#[derive(Debug, Clone)]
pub struct TokenBucket {
    rate_bps: f64,
    capacity_bytes: f64,
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    pub fn new(rate_bps: u64, now: Instant) -> Self {
        let rate = rate_bps.max(1024) as f64;
        let capacity = (rate * 0.25).max(16_384.0);
        Self {
            rate_bps: rate,
            capacity_bytes: capacity,
            tokens: capacity,
            last_refill: now,
        }
    }

    pub fn update_rate(&mut self, rate_bps: u64, now: Instant) {
        self.refill(now);
        let rate = rate_bps.max(1024) as f64;
        self.rate_bps = rate;
        self.capacity_bytes = (rate * 0.25).max(16_384.0);
        if self.tokens > self.capacity_bytes {
            self.tokens = self.capacity_bytes;
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.rate_bps).min(self.capacity_bytes);
            self.last_refill = now;
        }
    }

    /// Consumes `bytes` immediately if available, or returns the pacing delay required before sending.
    pub fn try_consume(&mut self, bytes: usize, now: Instant) -> Option<Duration> {
        self.refill(now);
        let needed = bytes as f64;
        if self.tokens >= needed {
            self.tokens -= needed;
            None
        } else {
            let deficit = needed - self.tokens;
            self.tokens = 0.0;
            let wait_secs = (deficit / self.rate_bps).min(0.25);
            Some(Duration::from_secs_f64(wait_secs))
        }
    }
}

#[derive(Debug, Clone)]
struct AppRateConfig {
    download_bps: Option<u64>,
    upload_bps: Option<u64>,
    priority: TrafficPriority,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WinDivertAddress {
    raw: [u8; 80],
}

impl Default for WinDivertAddress {
    fn default() -> Self {
        Self { raw: [0u8; 80] }
    }
}

impl WinDivertAddress {
    fn is_outbound(&self) -> bool {
        (self.raw[10] & 0x02) != 0
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct ScheduledPacket {
    pub release_at: Instant,
    pub priority_rank: u8,
    pub seq: u64,
    pub data: Vec<u8>,
    addr_raw: [u8; 80],
}

impl ScheduledPacket {
    pub fn priority_rank(p: TrafficPriority) -> u8 {
        match p {
            TrafficPriority::High => 0,
            TrafficPriority::Normal => 1,
            TrafficPriority::Low => 2,
        }
    }
}

impl Ord for ScheduledPacket {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.release_at
            .cmp(&other.release_at)
            .then_with(|| self.priority_rank.cmp(&other.priority_rank))
            .then_with(|| self.seq.cmp(&other.seq))
    }
}

impl PartialOrd for ScheduledPacket {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

struct PacerQueue {
    heap: Mutex<BinaryHeap<Reverse<ScheduledPacket>>>,
    cv: Condvar,
}

impl PacerQueue {
    fn new() -> Self {
        Self {
            heap: Mutex::new(BinaryHeap::new()),
            cv: Condvar::new(),
        }
    }

    fn push(&self, pkt: ScheduledPacket) -> bool {
        let mut heap = self.heap.lock();
        if heap.len() >= MAX_QUEUED_PACKETS {
            // Bounded backpressure: avoid unbounded OOM under burst flood
            return false;
        }
        heap.push(Reverse(pkt));
        self.cv.notify_one();
        true
    }

    fn wake(&self) {
        self.cv.notify_all();
    }
}

type FnWinDivertOpen = unsafe extern "system" fn(*const c_char, i32, i16, u64) -> isize;
type FnWinDivertRecv = unsafe extern "system" fn(isize, *mut c_void, u32, *mut u32, *mut WinDivertAddress) -> i32;
type FnWinDivertSend = unsafe extern "system" fn(isize, *const c_void, u32, *mut u32, *const WinDivertAddress) -> i32;
type FnWinDivertShutdown = unsafe extern "system" fn(isize, i32) -> i32;
type FnWinDivertClose = unsafe extern "system" fn(isize) -> i32;

struct WinDivertLibrary {
    module: HMODULE,
    open: FnWinDivertOpen,
    recv: FnWinDivertRecv,
    send: FnWinDivertSend,
    shutdown: Option<FnWinDivertShutdown>,
    close: FnWinDivertClose,
}

unsafe impl Send for WinDivertLibrary {}
unsafe impl Sync for WinDivertLibrary {}

impl Drop for WinDivertLibrary {
    fn drop(&mut self) {
        if !self.module.0.is_null() {
            unsafe {
                let _ = FreeLibrary(self.module);
            }
        }
    }
}

impl WinDivertLibrary {
    fn try_load() -> Result<Self, String> {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.push(dir.join("WinDivert.dll"));
                candidates.push(dir.join("resources").join("WinDivert.dll"));
                candidates.push(dir.join("scripts").join("WinDivert.dll"));
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(cwd.join("scripts").join("WinDivert.dll"));
            candidates.push(cwd.join("WinDivert.dll"));
        }

        let mut loaded: Option<HMODULE> = None;
        for path in &candidates {
            if path.exists() {
                let wide = to_wide_null(&path.to_string_lossy());
                if let Ok(m) = unsafe { LoadLibraryW(PCWSTR(wide.as_ptr())) } {
                    loaded = Some(m);
                    break;
                }
            }
        }
        if loaded.is_none() {
            let wide = to_wide_null("WinDivert.dll");
            if let Ok(m) = unsafe { LoadLibraryW(PCWSTR(wide.as_ptr())) } {
                loaded = Some(m);
            }
        }

        let module = loaded.ok_or_else(|| {
            "WinDivert.dll not found next to executable, scripts/, or PATH (run scripts/setup-windivert.ps1)".to_string()
        })?;

        unsafe {
            let resolve = |name: &[u8]| -> Result<*const c_void, String> {
                let proc = GetProcAddress(module, PCSTR(name.as_ptr()));
                proc.map(|f| f as *const c_void)
                    .ok_or_else(|| format!("missing WinDivert export {:?}", String::from_utf8_lossy(name)))
            };

            let open: FnWinDivertOpen = std::mem::transmute(resolve(b"WinDivertOpen\0")?);
            let recv: FnWinDivertRecv = std::mem::transmute(resolve(b"WinDivertRecv\0")?);
            let send: FnWinDivertSend = std::mem::transmute(resolve(b"WinDivertSend\0")?);
            let shutdown: Option<FnWinDivertShutdown> = GetProcAddress(module, PCSTR(c"WinDivertShutdown".as_ptr().cast()))
                .map(|f| std::mem::transmute(f as *const c_void));
            let close: FnWinDivertClose = std::mem::transmute(resolve(b"WinDivertClose\0")?);

            Ok(Self {
                module,
                open,
                recv,
                send,
                shutdown,
                close,
            })
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SocketTuple {
    pub proto: u8,
    pub local_ip: IpAddr,
    pub local_port: u16,
}

/// Resolves packet local tuple against socket table, falling back to wildcard `0.0.0.0` / `::` bindings.
pub fn resolve_socket_owner<'a>(
    socket_map: &'a HashMap<SocketTuple, String>,
    tuple: &SocketTuple,
) -> Option<&'a String> {
    if let Some(exact) = socket_map.get(tuple) {
        return Some(exact);
    }
    let wildcard_ip = match tuple.local_ip {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    socket_map.get(&SocketTuple {
        proto: tuple.proto,
        local_ip: wildcard_ip,
        local_port: tuple.local_port,
    })
}

/// Dynamic WinDivert Token Bucket packet rate shaper with fail-safe degradation and non-blocking pacer queue.
pub struct WinDivertSpeedLimiter {
    rules: Arc<RwLock<HashMap<String, AppRateConfig>>>,
    status: Arc<RwLock<WinDivertStatus>>,
    stop_flag: Arc<AtomicBool>,
    active_handle: Arc<AtomicIsize>,
    lib: Option<Arc<WinDivertLibrary>>,
    pacer: Arc<PacerQueue>,
    recv_worker: Option<JoinHandle<()>>,
    pacer_worker: Option<JoinHandle<()>>,
}

impl Default for WinDivertSpeedLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for WinDivertSpeedLimiter {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        self.pacer.wake();
        self.shutdown_active_handle();
        if let Some(handle) = self.recv_worker.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.pacer_worker.take() {
            let _ = handle.join();
        }
    }
}

impl WinDivertSpeedLimiter {
    fn shutdown_active_handle(&self) {
        if let Some(lib) = &self.lib {
            let h = self.active_handle.swap(INVALID_HANDLE_VALUE.0 as isize, Ordering::SeqCst);
            if h != INVALID_HANDLE_VALUE.0 as isize && h != 0 {
                unsafe {
                    if let Some(shutdown_fn) = lib.shutdown {
                        let _ = shutdown_fn(h, WINDIVERT_SHUTDOWN_BOTH);
                    }
                    let _ = (lib.close)(h);
                }
            }
        }
    }
    pub fn new() -> Self {
        let rules = Arc::new(RwLock::new(HashMap::new()));
        let status = Arc::new(RwLock::new(WinDivertStatus::StandbyNoRules));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let active_handle = Arc::new(AtomicIsize::new(INVALID_HANDLE_VALUE.0 as isize));
        let pacer = Arc::new(PacerQueue::new());

        let (lib, recv_worker, pacer_worker) = match WinDivertLibrary::try_load() {
            Err(reason) => {
                warn!("WinDivert speed limiter unavailable (fail-safe standby): {reason}");
                *status.write() = WinDivertStatus::Unavailable { reason };
                (None, None, None)
            }
            Ok(loaded) => {
                let lib = Arc::new(loaded);
                let recv_h = {
                    let lib_c = Arc::clone(&lib);
                    let rules_c = Arc::clone(&rules);
                    let status_c = Arc::clone(&status);
                    let stop_c = Arc::clone(&stop_flag);
                    let handle_c = Arc::clone(&active_handle);
                    let pacer_c = Arc::clone(&pacer);
                    thread::spawn(move || {
                        Self::run_shaper_loop(lib_c, rules_c, status_c, stop_c, handle_c, pacer_c);
                    })
                };
                let pacer_h = {
                    let lib_c = Arc::clone(&lib);
                    let stop_c = Arc::clone(&stop_flag);
                    let handle_c = Arc::clone(&active_handle);
                    let pacer_c = Arc::clone(&pacer);
                    thread::spawn(move || {
                        Self::run_pacer_loop(lib_c, stop_c, handle_c, pacer_c);
                    })
                };
                (Some(lib), Some(recv_h), Some(pacer_h))
            }
        };

        Self {
            rules,
            status,
            stop_flag,
            active_handle,
            lib,
            pacer,
            recv_worker,
            pacer_worker,
        }
    }

    pub fn status(&self) -> WinDivertStatus {
        self.status.read().clone()
    }

    fn run_pacer_loop(
        lib: Arc<WinDivertLibrary>,
        stop_flag: Arc<AtomicBool>,
        active_handle: Arc<AtomicIsize>,
        pacer: Arc<PacerQueue>,
    ) {
        let mut heap = pacer.heap.lock();
        while !stop_flag.load(Ordering::Relaxed) {
            let Some(Reverse(next)) = heap.peek() else {
                pacer.cv.wait(&mut heap);
                continue;
            };
            let now = Instant::now();
            if next.release_at > now {
                let wait_dur = next.release_at.duration_since(now);
                let _ = pacer.cv.wait_for(&mut heap, wait_dur);
                continue;
            }
            let Some(Reverse(pkt)) = heap.pop() else {
                continue;
            };
            drop(heap);

            let h = active_handle.load(Ordering::Acquire);
            if h != INVALID_HANDLE_VALUE.0 as isize && h != 0 {
                let addr = WinDivertAddress { raw: pkt.addr_raw };
                let mut send_len = 0u32;
                unsafe {
                    let _ = (lib.send)(
                        h,
                        pkt.data.as_ptr().cast(),
                        pkt.data.len() as u32,
                        &mut send_len,
                        &addr,
                    );
                }
            }
            heap = pacer.heap.lock();
        }
    }

    fn run_shaper_loop(
        lib: Arc<WinDivertLibrary>,
        rules: Arc<RwLock<HashMap<String, AppRateConfig>>>,
        status: Arc<RwLock<WinDivertStatus>>,
        stop_flag: Arc<AtomicBool>,
        active_handle: Arc<AtomicIsize>,
        pacer: Arc<PacerQueue>,
    ) {
        let filter_c = match CString::new("!loopback and (tcp or udp)") {
            Ok(c) => c,
            Err(_) => return,
        };
        let mut packet_buf = vec![0u8; 65_536];
        let mut dl_buckets: HashMap<String, TokenBucket> = HashMap::new();
        let mut ul_buckets: HashMap<String, TokenBucket> = HashMap::new();
        let mut socket_map: HashMap<SocketTuple, String> = HashMap::new();
        let mut last_socket_refresh = Instant::now() - Duration::from_secs(10);
        let mut seq = 0u64;

        while !stop_flag.load(Ordering::Relaxed) {
            let active_rules_count = rules.read().len();
            if active_rules_count == 0 {
                let prev = active_handle.swap(INVALID_HANDLE_VALUE.0 as isize, Ordering::SeqCst);
                if prev != INVALID_HANDLE_VALUE.0 as isize && prev != 0 {
                    unsafe {
                        let _ = (lib.close)(prev);
                    }
                }
                *status.write() = WinDivertStatus::StandbyNoRules;
                thread::sleep(Duration::from_millis(250));
                continue;
            }

            let mut handle = active_handle.load(Ordering::Acquire);
            if handle == INVALID_HANDLE_VALUE.0 as isize || handle == 0 {
                let h = unsafe { (lib.open)(filter_c.as_ptr(), 0, 0, 0) };
                if h == INVALID_HANDLE_VALUE.0 as isize || h == 0 {
                    let err = std::io::Error::last_os_error();
                    let reason = format!(
                        "WinDivertOpen failed ({err}); driver requires Administrator/LocalSystem"
                    );
                    warn!("{reason}");
                    *status.write() = WinDivertStatus::Unavailable { reason };
                    thread::sleep(Duration::from_secs(2));
                    continue;
                }
                active_handle.store(h, Ordering::Release);
                handle = h;
                info!("WinDivert packet shaper active for {active_rules_count} app rules");
            }

            *status.write() = WinDivertStatus::Active {
                shaped_apps: active_rules_count,
            };

            let now = Instant::now();
            if now.duration_since(last_socket_refresh) >= Duration::from_millis(400) {
                socket_map = snapshot_socket_owner_exes();
                last_socket_refresh = now;
            }

            let mut recv_len = 0u32;
            let mut addr = WinDivertAddress::default();
            let ok = unsafe {
                (lib.recv)(
                    handle,
                    packet_buf.as_mut_ptr().cast(),
                    packet_buf.len() as u32,
                    &mut recv_len,
                    &mut addr,
                )
            };
            if ok == 0 || recv_len == 0 {
                if stop_flag.load(Ordering::Relaxed) {
                    break;
                }
                continue;
            }

            let pkt = &packet_buf[..recv_len as usize];
            let outbound = addr.is_outbound();
            let mut scheduled_delay: Option<(Duration, TrafficPriority)> = None;

            if let Some(tuple) = parse_packet_local_tuple(pkt, outbound) {
                if let Some(exe_norm) = resolve_socket_owner(&socket_map, &tuple) {
                    let rule_opt = rules.read().get(exe_norm).cloned();
                    if let Some(cfg) = rule_opt {
                        let cap_opt = if outbound { cfg.upload_bps } else { cfg.download_bps };
                        if let Some(cap_bps) = cap_opt {
                            let buckets = if outbound { &mut ul_buckets } else { &mut dl_buckets };
                            let bucket = buckets
                                .entry(exe_norm.clone())
                                .or_insert_with(|| TokenBucket::new(cap_bps, now));
                            bucket.update_rate(cap_bps, now);
                            if let Some(delay) = bucket.try_consume(pkt.len(), now) {
                                if !delay.is_zero() {
                                    scheduled_delay = Some((delay, cfg.priority));
                                }
                            }
                        }
                    }
                }
            }

            // Enqueue ONLY throttled packets onto the pacer heap; unlimited apps bypass delay immediately!
            if let Some((delay, prio)) = scheduled_delay {
                seq = seq.wrapping_add(1);
                let queued = pacer.push(ScheduledPacket {
                    release_at: now + delay,
                    priority_rank: ScheduledPacket::priority_rank(prio),
                    seq,
                    data: pkt.to_vec(),
                    addr_raw: addr.raw,
                });
                if queued {
                    continue;
                }
            }

            let mut send_len = 0u32;
            unsafe {
                let _ = (lib.send)(handle, pkt.as_ptr().cast(), recv_len, &mut send_len, &addr);
            }
        }

        let prev = active_handle.swap(INVALID_HANDLE_VALUE.0 as isize, Ordering::SeqCst);
        if prev != INVALID_HANDLE_VALUE.0 as isize && prev != 0 {
            unsafe {
                let _ = (lib.close)(prev);
            }
        }
    }
}

impl SpeedLimiter for WinDivertSpeedLimiter {
    fn update_rules(&self, families: &[AppFamily]) -> DomainResult<()> {
        let mut next = HashMap::new();
        for fam in families {
            for exe in &fam.executables {
                if fam.effective_action_for(&exe.id) != RuleAction::Allow {
                    continue;
                }
                let limit = fam.effective_speed_limit_for(&exe.id);
                if limit.is_active() {
                    next.insert(
                        normalize_windows_path(&exe.exe_path),
                        AppRateConfig {
                            download_bps: limit.effective_download_bps(),
                            upload_bps: limit.effective_upload_bps(),
                            priority: limit.priority,
                        },
                    );
                }
            }
        }
        let empty = next.is_empty();
        *self.rules.write() = next;
        if empty {
            self.shutdown_active_handle();
            if self.lib.is_some() {
                *self.status.write() = WinDivertStatus::StandbyNoRules;
            }
        }
        Ok(())
    }

    fn clear_rules(&self) -> DomainResult<()> {
        self.rules.write().clear();
        self.shutdown_active_handle();
        if self.lib.is_some() {
            *self.status.write() = WinDivertStatus::StandbyNoRules;
        }
        Ok(())
    }
}

/// Parses IPv4/IPv6 TCP/UDP local endpoint tuple from raw IP packet bytes.
pub fn parse_packet_local_tuple(pkt: &[u8], outbound: bool) -> Option<SocketTuple> {
    if pkt.is_empty() {
        return None;
    }
    let version = pkt[0] >> 4;
    match version {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = ((pkt[0] & 0x0F) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl + 4 {
                return None;
            }
            let proto = pkt[9];
            if proto != 6 && proto != 17 {
                return None;
            }
            let local_ip = if outbound {
                IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]))
            } else {
                IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]))
            };
            let local_port = if outbound {
                u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]])
            } else {
                u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]])
            };
            Some(SocketTuple {
                proto,
                local_ip,
                local_port,
            })
        }
        6 => {
            if pkt.len() < 44 {
                return None;
            }
            let proto = pkt[6];
            if proto != 6 && proto != 17 {
                return None;
            }
            let ip_bytes: [u8; 16] = if outbound {
                pkt[8..24].try_into().ok()?
            } else {
                pkt[24..40].try_into().ok()?
            };
            let local_port = if outbound {
                u16::from_be_bytes([pkt[40], pkt[41]])
            } else {
                u16::from_be_bytes([pkt[42], pkt[43]])
            };
            Some(SocketTuple {
                proto,
                local_ip: IpAddr::V6(Ipv6Addr::from(ip_bytes)),
                local_port,
            })
        }
        _ => None,
    }
}

fn snapshot_socket_owner_exes() -> HashMap<SocketTuple, String> {
    let mut map = HashMap::new();
    let mut pid_paths: HashMap<u32, String> = HashMap::new();

    unsafe {
        // TCP v4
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
                let count = table.dwNumEntries as usize;
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), count);
                for row in rows {
                    let exe = pid_paths
                        .entry(row.dwOwningPid)
                        .or_insert_with(|| lookup_pid_exe_path(row.dwOwningPid).unwrap_or_default());
                    if !exe.is_empty() {
                        let ip = Ipv4Addr::from(row.dwLocalAddr.to_be());
                        let port = u16::from_be(row.dwLocalPort as u16);
                        map.insert(
                            SocketTuple {
                                proto: 6,
                                local_ip: IpAddr::V4(ip),
                                local_port: port,
                            },
                            exe.clone(),
                        );
                    }
                }
            }
        }

        // UDP v4
        let mut sz = 0u32;
        let _ = GetExtendedUdpTable(None, &mut sz, false, AF_INET.0 as u32, UDP_TABLE_OWNER_PID, 0);
        if sz > 0 {
            let mut buf = vec![0u8; sz as usize];
            if GetExtendedUdpTable(
                Some(buf.as_mut_ptr().cast()),
                &mut sz,
                false,
                AF_INET.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            ) == 0
            {
                let table = &*(buf.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>());
                let count = table.dwNumEntries as usize;
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), count);
                for row in rows {
                    let exe = pid_paths
                        .entry(row.dwOwningPid)
                        .or_insert_with(|| lookup_pid_exe_path(row.dwOwningPid).unwrap_or_default());
                    if !exe.is_empty() {
                        let ip = Ipv4Addr::from(row.dwLocalAddr.to_be());
                        let port = u16::from_be(row.dwLocalPort as u16);
                        map.insert(
                            SocketTuple {
                                proto: 17,
                                local_ip: IpAddr::V4(ip),
                                local_port: port,
                            },
                            exe.clone(),
                        );
                    }
                }
            }
        }

        // TCP v6
        let mut sz = 0u32;
        let _ = GetExtendedTcpTable(None, &mut sz, false, AF_INET6.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0);
        if sz > 0 {
            let mut buf = vec![0u8; sz as usize];
            if GetExtendedTcpTable(
                Some(buf.as_mut_ptr().cast()),
                &mut sz,
                false,
                AF_INET6.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            ) == 0
            {
                let table = &*(buf.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>());
                let count = table.dwNumEntries as usize;
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), count);
                for row in rows {
                    let exe = pid_paths
                        .entry(row.dwOwningPid)
                        .or_insert_with(|| lookup_pid_exe_path(row.dwOwningPid).unwrap_or_default());
                    if !exe.is_empty() {
                        let ip = Ipv6Addr::from(row.ucLocalAddr);
                        let port = u16::from_be(row.dwLocalPort as u16);
                        map.insert(
                            SocketTuple {
                                proto: 6,
                                local_ip: IpAddr::V6(ip),
                                local_port: port,
                            },
                            exe.clone(),
                        );
                    }
                }
            }
        }

        // UDP v6
        let mut sz = 0u32;
        let _ = GetExtendedUdpTable(None, &mut sz, false, AF_INET6.0 as u32, UDP_TABLE_OWNER_PID, 0);
        if sz > 0 {
            let mut buf = vec![0u8; sz as usize];
            if GetExtendedUdpTable(
                Some(buf.as_mut_ptr().cast()),
                &mut sz,
                false,
                AF_INET6.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            ) == 0
            {
                let table = &*(buf.as_ptr().cast::<MIB_UDP6TABLE_OWNER_PID>());
                let count = table.dwNumEntries as usize;
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), count);
                for row in rows {
                    let exe = pid_paths
                        .entry(row.dwOwningPid)
                        .or_insert_with(|| lookup_pid_exe_path(row.dwOwningPid).unwrap_or_default());
                    if !exe.is_empty() {
                        let ip = Ipv6Addr::from(row.ucLocalAddr);
                        let port = u16::from_be(row.dwLocalPort as u16);
                        map.insert(
                            SocketTuple {
                                proto: 17,
                                local_ip: IpAddr::V6(ip),
                                local_port: port,
                            },
                            exe.clone(),
                        );
                    }
                }
            }
        }
    }

    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_bucket_enforces_rate_limit_and_refills() {
        let t0 = Instant::now();
        let mut bucket = TokenBucket::new(100_000, t0);
        assert!(bucket.try_consume(10_000, t0).is_none());
        assert!(bucket.try_consume(15_000, t0).is_none());
        let delay = bucket.try_consume(5_000, t0).expect("must delay once bucket empty");
        assert!(delay > Duration::ZERO);

        let t1 = t0 + Duration::from_millis(100);
        assert!(bucket.try_consume(8_000, t1).is_none());
    }

    #[test]
    fn parses_ipv4_tcp_header_ports() {
        let mut pkt = vec![0u8; 24];
        pkt[0] = 0x45;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[192, 168, 1, 50]);
        pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
        pkt[20..22].copy_from_slice(&51234u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());

        let out = parse_packet_local_tuple(&pkt, true).expect("parse outbound");
        assert_eq!(out.proto, 6);
        assert_eq!(out.local_ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)));
        assert_eq!(out.local_port, 51234);

        let inc = parse_packet_local_tuple(&pkt, false).expect("parse inbound");
        assert_eq!(inc.local_ip, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(inc.local_port, 443);
    }

    #[test]
    fn resolves_wildcard_bound_sockets_for_ipv4_and_ipv6() {
        let mut map = HashMap::new();
        map.insert(
            SocketTuple {
                proto: 17,
                local_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                local_port: 5353,
            },
            r"c:\app\mdns.exe".into(),
        );
        map.insert(
            SocketTuple {
                proto: 17,
                local_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                local_port: 9000,
            },
            r"c:\app\v6.exe".into(),
        );

        let v4_pkt = SocketTuple {
            proto: 17,
            local_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
            local_port: 5353,
        };
        assert_eq!(resolve_socket_owner(&map, &v4_pkt).map(String::as_str), Some(r"c:\app\mdns.exe"));

        let v6_pkt = SocketTuple {
            proto: 17,
            local_ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
            local_port: 9000,
        };
        assert_eq!(resolve_socket_owner(&map, &v6_pkt).map(String::as_str), Some(r"c:\app\v6.exe"));
    }

    #[test]
    fn pacer_heap_orders_by_deadline_then_priority() {
        let now = Instant::now();
        let mut heap = BinaryHeap::new();
        heap.push(Reverse(ScheduledPacket {
            release_at: now,
            priority_rank: ScheduledPacket::priority_rank(TrafficPriority::Low),
            seq: 1,
            data: vec![1],
            addr_raw: [0u8; 80],
        }));
        heap.push(Reverse(ScheduledPacket {
            release_at: now,
            priority_rank: ScheduledPacket::priority_rank(TrafficPriority::High),
            seq: 2,
            data: vec![2],
            addr_raw: [0u8; 80],
        }));
        let first = heap.pop().unwrap().0;
        assert_eq!(first.data, vec![2]);
    }

    #[test]
    fn windivert_limiter_degrades_gracefully_without_driver() {
        let limiter = WinDivertSpeedLimiter::new();
        match limiter.status() {
            WinDivertStatus::StandbyNoRules
            | WinDivertStatus::Active { .. }
            | WinDivertStatus::Unavailable { .. } => {}
        }
    }
}
