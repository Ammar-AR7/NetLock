use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::ffi::{CString, c_char, c_void};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
    MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
    MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::core::{PCSTR, PCWSTR};

use crate::etw_traffic::{
    lookup_pid_exe_path, mib_table_rows, query_extended_tcp_table, query_extended_udp_table,
};
use crate::win_utils::{aligned_buffer_capacity_bytes, to_wide_null};

const WINDIVERT_SHUTDOWN_BOTH: i32 = 3;
const MAX_QUEUED_PACKETS: usize = 2048;
const TOKEN_BUCKET_MIN_BURST: f64 = 2_048.0;
const TOKEN_BUCKET_MAX_BURST: f64 = 262_144.0;

fn token_bucket_capacity(rate_bps: f64) -> f64 {
    (rate_bps * 0.25).clamp(TOKEN_BUCKET_MIN_BURST, TOKEN_BUCKET_MAX_BURST)
}

/// Pure token bucket rate limiter in bytes/sec with bounded burst and exact virtual-time pacing.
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
        let capacity = token_bucket_capacity(rate);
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
        self.capacity_bytes = token_bucket_capacity(rate);
        if self.tokens > self.capacity_bytes {
            self.tokens = self.capacity_bytes;
        }
    }

    fn refill(&mut self, now: Instant) {
        if now > self.last_refill {
            let elapsed = now.duration_since(self.last_refill).as_secs_f64();
            self.tokens = (self.tokens + elapsed * self.rate_bps).min(self.capacity_bytes);
            self.last_refill = now;
        }
    }

    /// Consumes `bytes` immediately if available, or advances virtual time and returns the pacing delay.
    pub fn try_consume(&mut self, bytes: usize, now: Instant) -> Option<Duration> {
        self.refill(now);
        let needed = bytes as f64;
        if self.tokens >= needed {
            self.tokens -= needed;
            None
        } else {
            let deficit = needed - self.tokens;
            let wait_secs = deficit / self.rate_bps;
            let base_time = now.max(self.last_refill);
            let release_at = base_time + Duration::from_secs_f64(wait_secs);
            self.tokens = 0.0;
            self.last_refill = release_at;
            Some(release_at.saturating_duration_since(now))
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

    fn clear(&self) {
        self.heap.lock().clear();
        self.cv.notify_all();
    }
}

struct HandleSlotState {
    handle: isize,
    in_flight: usize,
    shutdown_called: bool,
    closing: bool,
}

/// Refcounted WinDivert handle slot guaranteeing no use-after-close or double-close across recv/send/close.
struct ActiveHandleSlot {
    inner: Mutex<HandleSlotState>,
    cv: Condvar,
}

struct HandleGuard {
    slot: Arc<ActiveHandleSlot>,
    handle: isize,
}

impl Drop for HandleGuard {
    fn drop(&mut self) {
        let mut st = self.slot.inner.lock();
        st.in_flight = st.in_flight.saturating_sub(1);
        if st.in_flight == 0 {
            self.slot.cv.notify_all();
        }
    }
}

impl ActiveHandleSlot {
    fn new() -> Self {
        Self {
            inner: Mutex::new(HandleSlotState {
                handle: INVALID_HANDLE_VALUE.0 as isize,
                in_flight: 0,
                shutdown_called: false,
                closing: false,
            }),
            cv: Condvar::new(),
        }
    }

    fn is_closing(&self) -> bool {
        self.inner.lock().closing
    }

    fn acquire(self: &Arc<Self>) -> Option<HandleGuard> {
        let mut st = self.inner.lock();
        let inv = INVALID_HANDLE_VALUE.0 as isize;
        if st.handle == inv || st.handle == 0 || st.closing {
            return None;
        }
        st.in_flight += 1;
        Some(HandleGuard {
            slot: Arc::clone(self),
            handle: st.handle,
        })
    }

    /// Opens the WinDivert handle while holding the slot lock so `stop_flag` flips cannot race past Drop.
    fn open_or_acquire(
        self: &Arc<Self>,
        lib: &WinDivertLibrary,
        filter_c: &CString,
        stop_flag: &AtomicBool,
    ) -> Result<Option<(HandleGuard, bool)>, String> {
        let mut st = self.inner.lock();
        let inv = INVALID_HANDLE_VALUE.0 as isize;
        if stop_flag.load(Ordering::SeqCst) {
            return Ok(None);
        }
        if st.closing {
            if st.in_flight == 0 && st.handle != inv && st.handle != 0 {
                let stale = st.handle;
                st.handle = inv;
                st.closing = false;
                st.shutdown_called = false;
                drop(st);
                unsafe {
                    let _ = (lib.close)(stale);
                }
            }
            return Ok(None);
        }
        if st.handle != inv && st.handle != 0 {
            st.in_flight += 1;
            return Ok(Some((
                HandleGuard {
                    slot: Arc::clone(self),
                    handle: st.handle,
                },
                false,
            )));
        }
        let h = unsafe { (lib.open)(filter_c.as_ptr(), 0, 0, 0) };
        if h == inv || h == 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!(
                "WinDivertOpen failed ({err}); driver requires Administrator/LocalSystem"
            ));
        }
        st.handle = h;
        st.shutdown_called = false;
        st.closing = false;
        st.in_flight = 1;
        Ok(Some((
            HandleGuard {
                slot: Arc::clone(self),
                handle: h,
            },
            true,
        )))
    }

    /// Calls WinDivertShutdown first, waits up to 3s for all in-flight recv/send guards to exit, then closes once.
    /// Never closes a handle while `in_flight > 0` so use-after-close stays impossible even if a driver call stalls.
    fn shutdown_and_close(&self, lib: &WinDivertLibrary) {
        const SHUTDOWN_WAIT_TIMEOUT: Duration = Duration::from_secs(3);
        const SHUTDOWN_FALLBACK_TIMEOUT: Duration = Duration::from_millis(250);
        let inv = INVALID_HANDLE_VALUE.0 as isize;
        let to_close = {
            let mut st = self.inner.lock();
            if st.handle == inv || st.handle == 0 {
                st.closing = false;
                st.shutdown_called = false;
                return;
            }
            let h = st.handle;
            st.closing = true;
            if !st.shutdown_called {
                st.shutdown_called = true;
                if let Some(shutdown_fn) = lib.shutdown {
                    unsafe {
                        let _ = shutdown_fn(h, WINDIVERT_SHUTDOWN_BOTH);
                    }
                }
            }
            if st.in_flight > 0 {
                let wait_limit = if lib.shutdown.is_some() {
                    SHUTDOWN_WAIT_TIMEOUT
                } else {
                    SHUTDOWN_FALLBACK_TIMEOUT
                };
                let start = Instant::now();
                while st.in_flight > 0 {
                    let elapsed = start.elapsed();
                    if elapsed >= wait_limit {
                        warn!(
                            "Timed out after {:?} waiting for {} in-flight WinDivert call(s) to exit; deferring close to preserve handle safety",
                            wait_limit, st.in_flight
                        );
                        return;
                    }
                    let _ = self.cv.wait_for(&mut st, wait_limit - elapsed);
                }
            }
            if st.handle == h {
                st.handle = inv;
                st.closing = false;
                st.shutdown_called = false;
                Some(h)
            } else {
                None
            }
        };
        if let Some(h) = to_close {
            unsafe {
                let _ = (lib.close)(h);
            }
        }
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
                #[cfg(debug_assertions)]
                candidates.push(dir.join("scripts").join("WinDivert.dll"));
            }
        }
        #[cfg(debug_assertions)]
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

        let module = loaded.ok_or_else(|| {
            "WinDivert.dll not found next to executable or resources/ (run scripts/setup-windivert.ps1)".to_string()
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
    rules_version: Arc<AtomicU64>,
    status: Arc<RwLock<WinDivertStatus>>,
    stop_flag: Arc<AtomicBool>,
    shaper_wake: Arc<(Mutex<u64>, Condvar)>,
    handle_slot: Arc<ActiveHandleSlot>,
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
        self.wake_shaper();
        self.pacer.clear();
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
    fn wake_shaper(&self) {
        let mut seq = self.shaper_wake.0.lock();
        *seq = seq.wrapping_add(1);
        self.shaper_wake.1.notify_all();
    }

    fn shutdown_active_handle(&self) {
        self.pacer.clear();
        if let Some(lib) = &self.lib {
            self.handle_slot.shutdown_and_close(lib);
        }
    }

    fn set_standby_if_available(&self) {
        if self.lib.is_some() {
            let mut st = self.status.write();
            if !matches!(*st, WinDivertStatus::Unavailable { .. }) {
                *st = WinDivertStatus::StandbyNoRules;
            }
        }
    }

    pub fn new() -> Self {
        let rules = Arc::new(RwLock::new(HashMap::new()));
        let rules_version = Arc::new(AtomicU64::new(0));
        let status = Arc::new(RwLock::new(WinDivertStatus::StandbyNoRules));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let shaper_wake = Arc::new((Mutex::new(0u64), Condvar::new()));
        let handle_slot = Arc::new(ActiveHandleSlot::new());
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
                    let ver_c = Arc::clone(&rules_version);
                    let status_c = Arc::clone(&status);
                    let stop_c = Arc::clone(&stop_flag);
                    let wake_c = Arc::clone(&shaper_wake);
                    let slot_c = Arc::clone(&handle_slot);
                    let pacer_c = Arc::clone(&pacer);
                    thread::spawn(move || {
                        Self::run_shaper_loop(
                            lib_c, rules_c, ver_c, status_c, stop_c, wake_c, slot_c, pacer_c,
                        );
                    })
                };
                let pacer_h = {
                    let lib_c = Arc::clone(&lib);
                    let stop_c = Arc::clone(&stop_flag);
                    let slot_c = Arc::clone(&handle_slot);
                    let pacer_c = Arc::clone(&pacer);
                    thread::spawn(move || {
                        Self::run_pacer_loop(lib_c, stop_c, slot_c, pacer_c);
                    })
                };
                (Some(lib), Some(recv_h), Some(pacer_h))
            }
        };

        Self {
            rules,
            rules_version,
            status,
            stop_flag,
            shaper_wake,
            handle_slot,
            lib,
            pacer,
            recv_worker,
            pacer_worker,
        }
    }

    pub fn status(&self) -> WinDivertStatus {
        self.status.read().clone()
    }

    fn wait_shaper(wake: &(Mutex<u64>, Condvar), stop_flag: &AtomicBool, dur: Duration) {
        let mut seq = wake.0.lock();
        if stop_flag.load(Ordering::Acquire) {
            return;
        }
        let _ = wake.1.wait_for(&mut seq, dur);
    }

    fn run_pacer_loop(
        lib: Arc<WinDivertLibrary>,
        stop_flag: Arc<AtomicBool>,
        handle_slot: Arc<ActiveHandleSlot>,
        pacer: Arc<PacerQueue>,
    ) {
        let mut heap = pacer.heap.lock();
        while !stop_flag.load(Ordering::Acquire) {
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

            if let Some(guard) = handle_slot.acquire() {
                let addr = WinDivertAddress { raw: pkt.addr_raw };
                let mut send_len = 0u32;
                unsafe {
                    let _ = (lib.send)(
                        guard.handle,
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

    #[allow(clippy::too_many_arguments)]
    fn run_shaper_loop(
        lib: Arc<WinDivertLibrary>,
        rules: Arc<RwLock<HashMap<String, AppRateConfig>>>,
        rules_version: Arc<AtomicU64>,
        status: Arc<RwLock<WinDivertStatus>>,
        stop_flag: Arc<AtomicBool>,
        shaper_wake: Arc<(Mutex<u64>, Condvar)>,
        handle_slot: Arc<ActiveHandleSlot>,
        pacer: Arc<PacerQueue>,
    ) {
        let filter_c = match CString::new("!loopback and (tcp or udp)") {
            Ok(c) => c,
            Err(_) => return,
        };
        let mut packet_buf = vec![0u8; 65_536];
        let mut dl_buckets: HashMap<String, TokenBucket> = HashMap::new();
        let mut ul_buckets: HashMap<String, TokenBucket> = HashMap::new();
        let mut observed_rules_ver = rules_version.load(Ordering::Acquire);
        let mut socket_map: HashMap<SocketTuple, String> = HashMap::new();
        let mut last_socket_refresh = Instant::now() - Duration::from_secs(10);
        let mut seq = 0u64;
        let mut consecutive_recv_errors = 0u32;

        while !stop_flag.load(Ordering::Acquire) {
            let cur_ver = rules_version.load(Ordering::Acquire);
            let active_rules_count = {
                let cur_rules = rules.read();
                if cur_ver != observed_rules_ver {
                    dl_buckets.retain(|k, _| cur_rules.get(k).is_some_and(|c| c.download_bps.is_some()));
                    ul_buckets.retain(|k, _| cur_rules.get(k).is_some_and(|c| c.upload_bps.is_some()));
                    observed_rules_ver = cur_ver;
                }
                cur_rules.len()
            };

            if active_rules_count == 0 {
                pacer.clear();
                handle_slot.shutdown_and_close(&lib);
                dl_buckets.clear();
                ul_buckets.clear();
                {
                    let mut st = status.write();
                    if !matches!(*st, WinDivertStatus::Unavailable { .. }) {
                        *st = WinDivertStatus::StandbyNoRules;
                    }
                }
                Self::wait_shaper(&shaper_wake, &stop_flag, Duration::from_millis(250));
                continue;
            }

            let guard = match handle_slot.open_or_acquire(&lib, &filter_c, &stop_flag) {
                Ok(Some((g, opened_new))) => {
                    if opened_new {
                        info!("WinDivert packet shaper active for {active_rules_count} app rules");
                    }
                    g
                }
                Ok(None) => {
                    if stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    Self::wait_shaper(&shaper_wake, &stop_flag, Duration::from_millis(25));
                    continue;
                }
                Err(reason) => {
                    warn!("{reason}");
                    *status.write() = WinDivertStatus::Unavailable { reason };
                    Self::wait_shaper(&shaper_wake, &stop_flag, Duration::from_secs(2));
                    continue;
                }
            };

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
                    guard.handle,
                    packet_buf.as_mut_ptr().cast(),
                    packet_buf.len() as u32,
                    &mut recv_len,
                    &mut addr,
                )
            };
            if ok == 0 || recv_len == 0 {
                let closing = handle_slot.is_closing();
                drop(guard);
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                if !closing {
                    consecutive_recv_errors = consecutive_recv_errors.saturating_add(1);
                    if consecutive_recv_errors == 1 || consecutive_recv_errors % 100 == 0 {
                        warn!(
                            "WinDivertRecv failed/empty (count={consecutive_recv_errors}, os_err={})",
                            std::io::Error::last_os_error()
                        );
                    }
                    Self::wait_shaper(&shaper_wake, &stop_flag, Duration::from_millis(20));
                }
                continue;
            }
            consecutive_recv_errors = 0;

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

            if !stop_flag.load(Ordering::Acquire) {
                let mut send_len = 0u32;
                unsafe {
                    let _ = (lib.send)(guard.handle, pkt.as_ptr().cast(), recv_len, &mut send_len, &addr);
                }
            }
        }

        pacer.clear();
        handle_slot.shutdown_and_close(&lib);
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
        self.rules_version.fetch_add(1, Ordering::Release);
        if empty {
            self.shutdown_active_handle();
            self.set_standby_if_available();
        }
        self.wake_shaper();
        Ok(())
    }

    fn clear_rules(&self) -> DomainResult<()> {
        self.rules.write().clear();
        self.rules_version.fetch_add(1, Ordering::Release);
        self.shutdown_active_handle();
        self.set_standby_if_available();
        self.wake_shaper();
        Ok(())
    }
}

/// Parses IPv4/IPv6 TCP/UDP local endpoint tuple from raw IP packet bytes, skipping non-first fragments and walking IPv6 extension headers.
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
            // Non-first IPv4 fragment carries no TCP/UDP ports; skip/passthrough gracefully.
            let flags_frag = u16::from_be_bytes([pkt[6], pkt[7]]);
            if (flags_frag & 0x1FFF) != 0 {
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
            let mut next_hdr = pkt[6];
            let mut offset = 40usize;
            for _ in 0..8 {
                match next_hdr {
                    6 | 17 => break,
                    0 | 43 | 60 | 135 | 139 | 140 => {
                        if pkt.len() < offset + 2 {
                            return None;
                        }
                        next_hdr = pkt[offset];
                        let hdr_len = (pkt[offset + 1] as usize + 1) * 8;
                        offset = offset.checked_add(hdr_len)?;
                    }
                    44 => {
                        // IPv6 Fragment header: skip non-first fragments gracefully
                        if pkt.len() < offset + 8 {
                            return None;
                        }
                        let frag_field = u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]);
                        if (frag_field >> 3) != 0 {
                            return None;
                        }
                        next_hdr = pkt[offset];
                        offset = offset.checked_add(8)?;
                    }
                    51 => {
                        // Authentication Header (AH)
                        if pkt.len() < offset + 2 {
                            return None;
                        }
                        next_hdr = pkt[offset];
                        let hdr_len = (pkt[offset + 1] as usize + 2) * 4;
                        offset = offset.checked_add(hdr_len)?;
                    }
                    _ => return None,
                }
            }
            if (next_hdr != 6 && next_hdr != 17) || pkt.len() < offset + 4 {
                return None;
            }
            let ip_bytes: [u8; 16] = if outbound {
                pkt[8..24].try_into().ok()?
            } else {
                pkt[24..40].try_into().ok()?
            };
            let local_port = if outbound {
                u16::from_be_bytes([pkt[offset], pkt[offset + 1]])
            } else {
                u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]])
            };
            Some(SocketTuple {
                proto: next_hdr,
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
        if let Some(buf) = query_extended_tcp_table(AF_INET.0 as u32) {
            if aligned_buffer_capacity_bytes(&buf) >= std::mem::size_of::<MIB_TCPTABLE_OWNER_PID>() {
                let table = &*(buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>());
                let rows: &[MIB_TCPROW_OWNER_PID] =
                    mib_table_rows(&buf, table.dwNumEntries, table.table.as_ptr());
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

        if let Some(buf) = query_extended_udp_table(AF_INET.0 as u32) {
            if aligned_buffer_capacity_bytes(&buf) >= std::mem::size_of::<MIB_UDPTABLE_OWNER_PID>() {
                let table = &*(buf.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>());
                let rows: &[MIB_UDPROW_OWNER_PID] =
                    mib_table_rows(&buf, table.dwNumEntries, table.table.as_ptr());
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

        if let Some(buf) = query_extended_tcp_table(AF_INET6.0 as u32) {
            if aligned_buffer_capacity_bytes(&buf) >= std::mem::size_of::<MIB_TCP6TABLE_OWNER_PID>() {
                let table = &*(buf.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>());
                let rows: &[MIB_TCP6ROW_OWNER_PID] =
                    mib_table_rows(&buf, table.dwNumEntries, table.table.as_ptr());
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

        if let Some(buf) = query_extended_udp_table(AF_INET6.0 as u32) {
            if aligned_buffer_capacity_bytes(&buf) >= std::mem::size_of::<MIB_UDP6TABLE_OWNER_PID>() {
                let table = &*(buf.as_ptr().cast::<MIB_UDP6TABLE_OWNER_PID>());
                let rows: &[MIB_UDP6ROW_OWNER_PID] =
                    mib_table_rows(&buf, table.dwNumEntries, table.table.as_ptr());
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
        assert_eq!(delay, Duration::from_millis(50));

        // Virtual time advanced to t0+50ms, so at t0+100ms only 5_000 bytes are newly available
        let t1 = t0 + Duration::from_millis(100);
        let delay2 = bucket.try_consume(8_000, t1).expect("deficit must advance virtual time");
        assert_eq!(delay2, Duration::from_millis(30));

        // Low-rate deficit must not be clamped to 0.25s
        let mut slow = TokenBucket::new(2_000, t0);
        assert!(slow.try_consume(2_048, t0).is_none());
        let slow_delay = slow.try_consume(1_500, t0).expect("slow delay");
        assert_eq!(slow_delay, Duration::from_millis(750));
    }

    #[test]
    fn skips_ipv4_non_first_fragments_and_parses_ipv6_extension_headers() {
        let mut frag = vec![0u8; 24];
        frag[0] = 0x45;
        frag[6] = 0x00;
        frag[7] = 0x08; // frag offset != 0
        frag[9] = 6;
        assert!(parse_packet_local_tuple(&frag, true).is_none());

        // IPv6 + Hop-by-Hop (8 bytes) + TCP header (4 bytes)
        let mut v6 = vec![0u8; 40 + 8 + 4];
        v6[0] = 0x60;
        v6[6] = 0; // Hop-by-Hop
        v6[8..24].copy_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        v6[24..40].copy_from_slice(&"2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap().octets());
        v6[40] = 6; // next header TCP
        v6[41] = 0; // (0+1)*8 = 8 bytes
        v6[48..50].copy_from_slice(&55000u16.to_be_bytes());
        v6[50..52].copy_from_slice(&443u16.to_be_bytes());
        let parsed = parse_packet_local_tuple(&v6, true).expect("parse ipv6 hop-by-hop");
        assert_eq!(parsed.proto, 6);
        assert_eq!(parsed.local_port, 55000);

        // IPv6 non-first fragment must be skipped
        let mut v6_frag = vec![0u8; 40 + 8 + 4];
        v6_frag[0] = 0x60;
        v6_frag[6] = 44; // Fragment header
        v6_frag[40] = 17; // UDP
        v6_frag[42] = 0x00;
        v6_frag[43] = 0x08; // offset 1
        assert!(parse_packet_local_tuple(&v6_frag, true).is_none());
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
