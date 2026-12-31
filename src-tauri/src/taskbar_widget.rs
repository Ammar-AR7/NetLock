use netlock_domain::{AppSettings, NetworkAdapterKind};
use netlock_ipc::TrafficSnapshot;
use serde::{Deserialize, Serialize};
use tauri::AppHandle;

use crate::tray::TrayRuntimeState;

fn default_speed_unit() -> String {
    "bytes".to_string()
}

fn default_unit_mode() -> String {
    "auto".to_string()
}

fn default_layout() -> String {
    "horizontal".to_string()
}

/// Returns true only for a connected **physical** Wi-Fi / Ethernet / Mobile adapter
/// with at least one routable (non-APIPA) IP address. Excludes VMware/Hyper-V/VirtualBox/VPN.
pub fn is_physical_online_adapter(n: &netlock_domain::ActiveNetworkInfo) -> bool {
    if !n.is_connected || n.is_vpn_or_warp {
        return false;
    }
    if !matches!(
        n.kind,
        NetworkAdapterKind::Wifi | NetworkAdapterKind::Ethernet | NetworkAdapterKind::Mobile
    ) {
        return false;
    }
    let combined = format!(
        "{} {}",
        n.interface_name.to_ascii_lowercase(),
        n.friendly_name.to_ascii_lowercase()
    );
    const VIRTUAL_TOKENS: &[&str] = &[
        "vmware",
        "vmnet",
        "virtualbox",
        "vbox",
        "vethernet",
        "hyper-v",
        "wi-fi direct",
        "virtual adapter",
        "bluetooth",
        "loopback",
        "npcap",
        "teredo",
        "6to4",
        "isatap",
        "tailscale",
        "zerotier",
        "nordlynx",
    ];
    if VIRTUAL_TOKENS.iter().any(|tok| combined.contains(tok)) {
        return false;
    }
    let has_routable_v4 = n
        .ipv4_addresses
        .iter()
        .any(|ip| !ip.starts_with("169.254.") && ip != "0.0.0.0" && !ip.is_empty());
    let has_v6 = n
        .ipv6_addresses
        .iter()
        .any(|ip| !ip.starts_with("fe80:") && ip != "::1" && !ip.is_empty());
    has_routable_v4 || has_v6
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskbarWidgetConfig {
    pub enabled: bool,
    pub metric: String,
    pub show_total: bool,
    pub offset_x: i32,
    pub offset_y: i32,
    pub locale: String,
    pub theme: String,
    #[serde(default = "default_speed_unit")]
    pub speed_unit: String,
    #[serde(default = "default_unit_mode")]
    pub unit_mode: String,
    #[serde(default = "default_true")]
    pub fixed_width: bool,
    #[serde(default = "default_layout")]
    pub layout: String,
    #[serde(default)]
    pub show_cpu: bool,
    #[serde(default)]
    pub show_ram: bool,
    #[serde(default)]
    pub show_sparkline: bool,
    #[serde(default)]
    pub multi_monitor: bool,
    #[serde(default)]
    pub floating_mode: bool,
    #[serde(default)]
    pub click_through: bool,
    #[serde(default = "default_true")]
    pub auto_hide_offline: bool,
}

impl Default for TaskbarWidgetConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            metric: "today".to_string(),
            show_total: true,
            offset_x: 0,
            offset_y: 0,
            locale: "ar".to_string(),
            theme: "dark".to_string(),
            speed_unit: default_speed_unit(),
            unit_mode: default_unit_mode(),
            fixed_width: true,
            layout: default_layout(),
            show_cpu: false,
            show_ram: false,
            show_sparkline: false,
            multi_monitor: false,
            floating_mode: false,
            click_through: false,
            auto_hide_offline: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RectI32 {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl RectI32 {
    #[inline]
    pub fn width(self) -> i32 {
        (self.right - self.left).max(0)
    }

    #[inline]
    pub fn height(self) -> i32 {
        (self.bottom - self.top).max(0)
    }
}

pub fn normalize_metric(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "session" => "session".to_string(),
        "month" => "month".to_string(),
        _ => "today".to_string(),
    }
}

pub fn normalize_locale(raw: &str) -> String {
    if raw.trim().eq_ignore_ascii_case("en") {
        "en".to_string()
    } else {
        "ar".to_string()
    }
}

pub fn normalize_theme(raw: &str) -> String {
    if raw.trim().eq_ignore_ascii_case("light") {
        "light".to_string()
    } else {
        "dark".to_string()
    }
}

pub fn sanitize_config(mut cfg: TaskbarWidgetConfig) -> TaskbarWidgetConfig {
    cfg.metric = normalize_metric(&cfg.metric);
    cfg.locale = normalize_locale(&cfg.locale);
    cfg.theme = normalize_theme(&cfg.theme);
    cfg.offset_x = cfg.offset_x.clamp(-4000, 4000);
    cfg.offset_y = cfg.offset_y.clamp(-4000, 4000);
    cfg.speed_unit = if cfg.speed_unit.trim().eq_ignore_ascii_case("bits") {
        "bits".to_string()
    } else {
        "bytes".to_string()
    };
    cfg.unit_mode = match cfg.unit_mode.trim().to_ascii_lowercase().as_str() {
        "kb" => "kb".to_string(),
        "mb" => "mb".to_string(),
        _ => "auto".to_string(),
    };
    cfg.layout = if cfg.layout.trim().eq_ignore_ascii_case("vertical") {
        "vertical".to_string()
    } else {
        "horizontal".to_string()
    };
    cfg
}

/// Compares only fields that affect native Win32 widget layout, text, or visibility.
/// `theme` is intentionally ignored because the widget auto-follows Windows' `SystemUsesLightTheme`.
fn widget_layout_changed(a: &TaskbarWidgetConfig, b: &TaskbarWidgetConfig) -> bool {
    a.enabled != b.enabled
        || a.metric != b.metric
        || a.show_total != b.show_total
        || a.offset_x != b.offset_x
        || a.offset_y != b.offset_y
        || a.locale != b.locale
        || a.speed_unit != b.speed_unit
        || a.unit_mode != b.unit_mode
        || a.fixed_width != b.fixed_width
        || a.layout != b.layout
        || a.show_cpu != b.show_cpu
        || a.show_ram != b.show_ram
        || a.show_sparkline != b.show_sparkline
        || a.multi_monitor != b.multi_monitor
        || a.floating_mode != b.floating_mode
        || a.click_through != b.click_through
        || a.auto_hide_offline != b.auto_hide_offline
}

/// Formats throughput in bytes/s (`KB/s`) or bits/s (`Kb/s`), honoring fixed unit & width.
pub fn format_speed_rate_with(
    bps: u64,
    speed_unit: &str,
    unit_mode: &str,
    fixed_width: bool,
) -> String {
    let is_bits = speed_unit.eq_ignore_ascii_case("bits");
    let raw = if is_bits {
        (bps as f64) * 8.0
    } else {
        bps as f64
    };
    let (u_b, u_k, u_m, u_g) = if is_bits {
        ("b/s", "Kb/s", "Mb/s", "Gb/s")
    } else {
        ("B/s", "KB/s", "MB/s", "GB/s")
    };
    const K: f64 = 1024.0;
    const M: f64 = 1024.0 * 1024.0;
    const G: f64 = 1024.0 * 1024.0 * 1024.0;

    let out = match unit_mode {
        "kb" => format!("{:.1} {u_k}", raw / K),
        "mb" => format!("{:.2} {u_m}", raw / M),
        _ => {
            if raw < K {
                format!("{} {u_b}", raw.round() as u64)
            } else if raw < 100.0 * K {
                format!("{:.2} {u_k}", raw / K)
            } else if raw < M {
                format!("{:.1} {u_k}", raw / K)
            } else if raw < 100.0 * M {
                format!("{:.2} {u_m}", raw / M)
            } else if raw < G {
                format!("{:.1} {u_m}", raw / M)
            } else {
                format!("{:.2} {u_g}", raw / G)
            }
        }
    };
    if fixed_width {
        format!("{out:>10}")
    } else {
        out
    }
}

#[allow(dead_code)]
pub fn format_speed_rate(bps: u64) -> String {
    format_speed_rate_with(bps, "bytes", "auto", false)
}

/// Pure User-Mode CPU & RAM sampling using `GetSystemTimes` + `GlobalMemoryStatusEx`
/// (zero kernel drivers / no WinRing0).
fn append_sys_metrics(mut base: String, show_cpu: bool, show_ram: bool) -> String {
    if !show_cpu && !show_ram {
        return base;
    }
    let (cpu_pct, ram_pct) = sample_cpu_ram_percent();
    if show_cpu {
        if let Some(c) = cpu_pct {
            base.push_str(&format!("  C:{c}%"));
        }
    }
    if show_ram {
        if let Some(r) = ram_pct {
            base.push_str(&format!("  R:{r}%"));
        }
    }
    base
}

#[cfg(windows)]
fn sample_cpu_ram_percent() -> (Option<u32>, Option<u32>) {
    use std::sync::Mutex;
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    use windows::Win32::System::Threading::GetSystemTimes;

    static PREV: Mutex<Option<(u64, u64, u64)>> = Mutex::new(None);

    let ft_to_u64 = |ft: FILETIME| -> u64 { ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64 };

    let cpu = unsafe {
        let mut idle = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        if GetSystemTimes(Some(&mut idle), Some(&mut kernel), Some(&mut user)).is_ok() {
            let i = ft_to_u64(idle);
            let k = ft_to_u64(kernel);
            let u = ft_to_u64(user);
            let mut prev = PREV.lock().unwrap_or_else(|p| p.into_inner());
            let pct = prev.and_then(|(pi, pk, pu)| {
                let di = i.saturating_sub(pi);
                let dk = k.saturating_sub(pk);
                let du = u.saturating_sub(pu);
                let total = dk.saturating_add(du);
                if total == 0 {
                    None
                } else {
                    let busy = total.saturating_sub(di);
                    Some(((busy.saturating_mul(100)) / total).min(100) as u32)
                }
            });
            *prev = Some((i, k, u));
            pct
        } else {
            None
        }
    };

    let ram = unsafe {
        let mut mem = MEMORYSTATUSEX {
            dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
            ..Default::default()
        };
        if GlobalMemoryStatusEx(&mut mem).is_ok() {
            Some(mem.dwMemoryLoad.min(100))
        } else {
            None
        }
    };

    (cpu, ram)
}

#[cfg(not(windows))]
fn sample_cpu_ram_percent() -> (Option<u32>, Option<u32>) {
    (None, None)
}

pub fn format_total_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;

    let v = bytes as f64;
    if v < KB {
        format!("{bytes} B")
    } else if v < MB {
        format!("{:.2} KB", v / KB)
    } else if v < GB {
        format!("{:.2} MB", v / MB)
    } else if v < TB {
        format!("{:.2} GB", v / GB)
    } else {
        format!("{:.2} TB", v / TB)
    }
}

pub fn pick_total_bytes(snap: &TrafficSnapshot, metric: &str) -> u64 {
    match metric {
        "session" => snap
            .total_session_download_bytes
            .saturating_add(snap.total_session_upload_bytes),
        "month" => snap
            .total_month_download_bytes
            .saturating_add(snap.total_month_upload_bytes),
        _ => snap
            .total_today_download_bytes
            .saturating_add(snap.total_today_upload_bytes),
    }
}

pub fn rect_intersection(a: RectI32, b: RectI32) -> Option<RectI32> {
    let left = a.left.max(b.left);
    let top = a.top.max(b.top);
    let right = a.right.min(b.right);
    let bottom = a.bottom.min(b.bottom);
    if right > left && bottom > top {
        Some(RectI32 {
            left,
            top,
            right,
            bottom,
        })
    } else {
        None
    }
}

/// Returns `true` only when the taskbar itself is genuinely revealed on screen.
/// Auto-hidden Windows 10/11 taskbars keep `IsWindowVisible == true` while sliding
/// off-screen to a 1–2 px sliver along the monitor edge.
pub fn is_taskbar_revealed(shell: RectI32, monitor: RectI32) -> bool {
    let shell_w = shell.width();
    let shell_h = shell.height();
    if shell_w < 16 || shell_h < 16 {
        return false;
    }
    let Some(inter) = rect_intersection(shell, monitor) else {
        return false;
    };
    if shell_w >= shell_h {
        inter.width() >= (shell_w / 2).max(64) && inter.height() >= (shell_h * 3) / 4
    } else {
        inter.height() >= (shell_h / 2).max(64) && inter.width() >= (shell_w * 3) / 4
    }
}

/// Hides the widget only when a fullscreen app genuinely covers the taskbar.
/// If the user brings the taskbar above a maximized or fullscreen window, keep showing it.
pub fn should_hide_for_fullscreen(
    shell_is_above_fg: bool,
    fg_is_above_shell: bool,
    fg_covers_monitor: bool,
    quns_fullscreen: bool,
) -> bool {
    if shell_is_above_fg {
        return false;
    }
    if quns_fullscreen {
        return true;
    }
    fg_covers_monitor && fg_is_above_shell
}

pub fn clamp_to_rect(x: i32, y: i32, w: i32, h: i32, bounds: RectI32) -> (i32, i32) {
    let max_x = (bounds.right - w).max(bounds.left);
    let max_y = (bounds.bottom - h).max(bounds.top);
    (x.clamp(bounds.left, max_x), y.clamp(bounds.top, max_y))
}

pub fn compute_taskbar_anchor(
    shell: RectI32,
    tray: Option<RectI32>,
    monitor: RectI32,
    win_w: i32,
    win_h: i32,
    gap: i32,
    offset_x: i32,
    offset_y: i32,
) -> (i32, i32) {
    let shell_w = shell.width();
    let shell_h = shell.height();
    let is_horizontal = shell_w >= shell_h;

    let (base_x, base_y) = if is_horizontal {
        let y = shell.top + (shell_h - win_h) / 2;
        let x = if let Some(t) = tray {
            // Detect whether system tray is on the right (LTR) or left (RTL) edge of the taskbar.
            let tray_on_right = (t.left - shell.left) >= (shell.right - t.right);
            if tray_on_right {
                t.left - win_w - gap
            } else {
                t.right + gap
            }
        } else {
            shell.right - win_w - gap
        };
        (x, y)
    } else {
        // Vertical taskbar (left or right edge).
        let x = shell.left + (shell_w - win_w) / 2;
        let y = if let Some(t) = tray {
            t.top - win_h - gap
        } else {
            shell.bottom - win_h - gap
        };
        (x, y)
    };

    clamp_to_rect(
        base_x.saturating_add(offset_x),
        base_y.saturating_add(offset_y),
        win_w,
        win_h,
        monitor,
    )
}

#[cfg(target_os = "windows")]
mod win_widget {
    use super::*;
    use std::cell::RefCell;
    use std::ffi::c_void;
    use std::rc::Rc;
    use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
    use std::sync::{mpsc, Mutex, OnceLock};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};
    use tauri::Emitter;
    use windows::core::{w, PCWSTR};
    use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, POINT, RECT, SIZE, WPARAM};
    use windows::Win32::Graphics::Gdi::{
        CreateCompatibleDC, CreateDIBSection, CreateFontW, DeleteDC, DeleteObject, DrawTextW,
        GetDC, GetDeviceCaps, GetMonitorInfoW, MonitorFromWindow, ReleaseDC, SelectObject,
        SetBkMode, SetTextColor, ANTIALIASED_QUALITY, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
        BLENDFUNCTION, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET, DEFAULT_PITCH, DIB_RGB_COLORS,
        DT_CALCRECT, DT_LEFT, DT_NOPREFIX, DT_RIGHT, DT_RTLREADING, DT_SINGLELINE, DT_VCENTER,
        FF_DONTCARE, FW_NORMAL, FW_SEMIBOLD, HBITMAP, HDC, HFONT, HGDIOBJ, LOGPIXELSY,
        MONITORINFO, MONITOR_DEFAULTTONEAREST, OUT_TT_PRECIS, TRANSPARENT,
    };
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};
    use windows::Win32::UI::Accessibility::{SetWinEventHook, UnhookWinEvent, HWINEVENTHOOK};
    use windows::Win32::UI::HiDpi::GetDpiForWindow;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        ReleaseCapture, SetCapture, TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT,
    };
    use windows::Win32::UI::Shell::{
        SHQueryUserNotificationState, QUNS_PRESENTATION_MODE, QUNS_RUNNING_D3D_FULL_SCREEN,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
        DispatchMessageW, FindWindowExW, FindWindowW, GetClassNameW, GetCursorPos,
        GetForegroundWindow, GetMessageW, GetWindow, GetWindowLongPtrW, GetWindowLongW,
        GetWindowRect, GetWindowThreadProcessId, IsWindow, IsWindowVisible, KillTimer,
        LoadCursorW, PostMessageW, PostQuitMessage, RegisterClassExW, RegisterWindowMessageW,
        SetCursor, SetForegroundWindow, SetTimer, SetWindowLongPtrW, SetWindowPos, ShowWindow,
        TrackPopupMenu, TranslateMessage, UpdateLayeredWindow, CS_DBLCLKS, EVENT_OBJECT_HIDE,
        EVENT_OBJECT_LOCATIONCHANGE, EVENT_OBJECT_SHOW, EVENT_SYSTEM_FOREGROUND, GWL_EXSTYLE,
        GWLP_USERDATA, GW_HWNDNEXT, GW_HWNDPREV, HWND_TOPMOST, IDC_HAND, IDC_SIZEALL, MF_CHECKED,
        MF_SEPARATOR, MF_STRING, MSG, OBJID_WINDOW, SET_WINDOW_POS_FLAGS, SWP_NOACTIVATE,
        SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, SWP_SHOWWINDOW, SW_HIDE, TPM_NONOTIFY,
        TPM_RETURNCMD, TPM_RIGHTBUTTON, ULW_ALPHA, WINEVENT_OUTOFCONTEXT, WINEVENT_SKIPOWNPROCESS,
        WM_APP, WM_CAPTURECHANGED, WM_DESTROY, WM_DISPLAYCHANGE, WM_DPICHANGED, WM_LBUTTONDBLCLK,
        WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WM_NCDESTROY, WM_NULL, WM_RBUTTONUP,
        WM_SETCURSOR, WM_SETTINGCHANGE, WM_TIMER, WNDCLASSEXW, WS_EX_LAYERED, WS_EX_NOACTIVATE,
        WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_EX_TRANSPARENT, WS_POPUP,
    };

    const AC_SRC_OVER_U8: u8 = 0;
    const AC_SRC_ALPHA_U8: u8 = 1;
    const WM_MOUSELEAVE_MSG: u32 = 0x02A3;
    const WM_APP_CONFIG_UPDATED: u32 = WM_APP + 101;
    const WM_APP_DATA_UPDATED: u32 = WM_APP + 102;
    const WM_APP_SHUTDOWN: u32 = WM_APP + 103;
    const WM_APP_SHELL_EVENT: u32 = WM_APP + 104;
    const TIMER_REANCHOR_ID: usize = 1;
    const TIMER_WATCHDOG_MS: u32 = 120;
    const THEME_REFRESH_INTERVAL: Duration = Duration::from_secs(2);
    const DRAG_THRESHOLD_PX: i32 = 5;
    const ZORDER_WALK_LIMIT: usize = 512;

    static WIDGET_HWND_RAW: AtomicIsize = AtomicIsize::new(0);
    static WATCHED_SHELL_HWND: AtomicIsize = AtomicIsize::new(0);
    static WATCHED_TRAY_HWND: AtomicIsize = AtomicIsize::new(0);
    static SHELL_EVENT_PENDING: AtomicBool = AtomicBool::new(false);

    const MENU_OPEN_DASHBOARD: usize = 1001;
    const MENU_METRIC_TODAY: usize = 1002;
    const MENU_METRIC_SESSION: usize = 1003;
    const MENU_METRIC_MONTH: usize = 1004;
    const MENU_TOGGLE_TOTAL: usize = 1005;
    const MENU_RESET_POS: usize = 1006;
    const MENU_HIDE_WIDGET: usize = 1007;

    #[derive(Clone, Default)]
    struct SharedWidgetData {
        config: TaskbarWidgetConfig,
        upload_bps: u64,
        download_bps: u64,
        total_session_bytes: u64,
        total_today_bytes: u64,
        total_month_bytes: u64,
        online: bool,
        app: Option<AppHandle>,
        tray_state: Option<TrayRuntimeState>,
    }

    struct WidgetHandle {
        hwnd_raw: isize,
        join: Option<JoinHandle<()>>,
    }

    static SHARED: OnceLock<Mutex<SharedWidgetData>> = OnceLock::new();
    static WORKER: OnceLock<Mutex<Option<WidgetHandle>>> = OnceLock::new();

    fn shared() -> &'static Mutex<SharedWidgetData> {
        SHARED.get_or_init(|| Mutex::new(SharedWidgetData::default()))
    }

    fn worker() -> &'static Mutex<Option<WidgetHandle>> {
        WORKER.get_or_init(|| Mutex::new(None))
    }

    fn lock_shared() -> std::sync::MutexGuard<'static, SharedWidgetData> {
        match shared().lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }

    fn post_to_widget(msg: u32) {
        let hwnd_raw = match worker().lock() {
            Ok(g) => g.as_ref().map(|h| h.hwnd_raw).unwrap_or(0),
            Err(p) => p.into_inner().as_ref().map(|h| h.hwnd_raw).unwrap_or(0),
        };
        if hwnd_raw != 0 {
            unsafe {
                let _ = PostMessageW(Some(HWND(hwnd_raw as *mut c_void)), msg, WPARAM(0), LPARAM(0));
            }
        }
    }

    struct DibSurface {
        hdc: HDC,
        bmp: HBITMAP,
        old_obj: HGDIOBJ,
        bits: *mut u8,
        width: i32,
        height: i32,
    }

    impl DibSurface {
        fn new(width: i32, height: i32) -> Option<Self> {
            let w = width.max(1);
            let h = height.max(1);
            unsafe {
                let screen_dc = GetDC(None);
                let hdc = CreateCompatibleDC(if screen_dc.is_invalid() {
                    None
                } else {
                    Some(screen_dc)
                });
                if !screen_dc.is_invalid() {
                    let _ = ReleaseDC(None, screen_dc);
                }
                if hdc.is_invalid() {
                    return None;
                }

                let bmi = BITMAPINFO {
                    bmiHeader: BITMAPINFOHEADER {
                        biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                        biWidth: w,
                        biHeight: -h, // top-down DIB
                        biPlanes: 1,
                        biBitCount: 32,
                        biCompression: BI_RGB.0,
                        ..Default::default()
                    },
                    ..Default::default()
                };

                let mut bits_ptr: *mut c_void = std::ptr::null_mut();
                let bmp = match CreateDIBSection(Some(hdc), &bmi, DIB_RGB_COLORS, &mut bits_ptr, None, 0) {
                    Ok(b) if !b.is_invalid() && !bits_ptr.is_null() => b,
                    _ => {
                        let _ = DeleteDC(hdc);
                        return None;
                    }
                };
                let old_obj = SelectObject(hdc, bmp.into());
                Some(Self {
                    hdc,
                    bmp,
                    old_obj,
                    bits: bits_ptr.cast::<u8>(),
                    width: w,
                    height: h,
                })
            }
        }

        fn ensure_size(&mut self, width: i32, height: i32) -> bool {
            let w = width.max(1);
            let h = height.max(1);
            if self.width == w && self.height == h {
                return true;
            }
            if let Some(next) = Self::new(w, h) {
                *self = next;
                true
            } else {
                false
            }
        }

        fn pixels_mut(&mut self) -> &mut [u8] {
            let len = (self.width as usize)
                .saturating_mul(self.height as usize)
                .saturating_mul(4);
            unsafe { std::slice::from_raw_parts_mut(self.bits, len) }
        }

        fn clear(&mut self) {
            self.pixels_mut().fill(0);
        }
    }

    impl Drop for DibSurface {
        fn drop(&mut self) {
            unsafe {
                if !self.hdc.is_invalid() {
                    if !self.old_obj.is_invalid() {
                        let _ = SelectObject(self.hdc, self.old_obj);
                    }
                    if !self.bmp.is_invalid() {
                        let _ = DeleteObject(self.bmp.into());
                    }
                    let _ = DeleteDC(self.hdc);
                }
            }
        }
    }

    struct WidgetWindowState {
        taskbar_created_msg: u32,
        dst_dib: Option<DibSurface>,
        txt_dib: Option<DibSurface>,
        font_speed: HFONT,
        font_arrow: HFONT,
        font_label: HFONT,
        font_total: HFONT,
        last_dpi: u32,
        width: i32,
        height: i32,
        x: i32,
        y: i32,
        visible: bool,
        hovered: bool,
        tracking_leave: bool,
        dragging: bool,
        drag_moved: bool,
        drag_start_cursor: POINT,
        drag_start_offset: (i32, i32),
        live_offset: (i32, i32),
        menu_open: bool,
        destroyed: bool,
        light_taskbar: bool,
        needs_paint: bool,
        timer_active: bool,
        last_theme_check: Instant,
        fg_hook: HWINEVENTHOOK,
        shell_show_hide_hook: HWINEVENTHOOK,
        shell_loc_hook: HWINEVENTHOOK,
        hooked_shell_hwnd: isize,
        hooked_shell_tid: u32,
    }

    impl WidgetWindowState {
        fn new(taskbar_created_msg: u32) -> Self {
            Self {
                taskbar_created_msg,
                dst_dib: DibSurface::new(160, 40),
                txt_dib: DibSurface::new(160, 40),
                font_speed: HFONT::default(),
                font_arrow: HFONT::default(),
                font_label: HFONT::default(),
                font_total: HFONT::default(),
                last_dpi: 0,
                width: 160,
                height: 40,
                x: 0,
                y: 0,
                visible: false,
                hovered: false,
                tracking_leave: false,
                dragging: false,
                drag_moved: false,
                drag_start_cursor: POINT { x: 0, y: 0 },
                drag_start_offset: (0, 0),
                live_offset: (0, 0),
                menu_open: false,
                destroyed: false,
                light_taskbar: is_light_taskbar(),
                needs_paint: true,
                timer_active: false,
                last_theme_check: Instant::now(),
                fg_hook: HWINEVENTHOOK::default(),
                shell_show_hide_hook: HWINEVENTHOOK::default(),
                shell_loc_hook: HWINEVENTHOOK::default(),
                hooked_shell_hwnd: 0,
                hooked_shell_tid: 0,
            }
        }

        fn unhook_shell_hooks(&mut self) {
            unsafe {
                if !self.shell_show_hide_hook.is_invalid() {
                    let _ = UnhookWinEvent(self.shell_show_hide_hook);
                    self.shell_show_hide_hook = HWINEVENTHOOK::default();
                }
                if !self.shell_loc_hook.is_invalid() {
                    let _ = UnhookWinEvent(self.shell_loc_hook);
                    self.shell_loc_hook = HWINEVENTHOOK::default();
                }
            }
            self.hooked_shell_hwnd = 0;
            self.hooked_shell_tid = 0;
            WATCHED_SHELL_HWND.store(0, Ordering::Release);
            WATCHED_TRAY_HWND.store(0, Ordering::Release);
        }

        fn teardown_tracking(&mut self, hwnd: HWND) {
            if self.timer_active {
                unsafe {
                    let _ = KillTimer(Some(hwnd), TIMER_REANCHOR_ID);
                }
                self.timer_active = false;
            }
            unsafe {
                if !self.fg_hook.is_invalid() {
                    let _ = UnhookWinEvent(self.fg_hook);
                    self.fg_hook = HWINEVENTHOOK::default();
                }
            }
            self.unhook_shell_hooks();
            SHELL_EVENT_PENDING.store(false, Ordering::Release);
        }

        fn ensure_tracking(&mut self, hwnd: HWND, shell_hwnd: Option<HWND>, tray_hwnd: Option<HWND>) {
            if !self.timer_active {
                unsafe {
                    let _ = SetTimer(Some(hwnd), TIMER_REANCHOR_ID, TIMER_WATCHDOG_MS, None);
                }
                self.timer_active = true;
            }
            unsafe {
                if self.fg_hook.is_invalid() {
                    self.fg_hook = SetWinEventHook(
                        EVENT_SYSTEM_FOREGROUND,
                        EVENT_SYSTEM_FOREGROUND,
                        None,
                        Some(win_event_proc),
                        0,
                        0,
                        WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS,
                    );
                }
            }

            let Some(sh) = shell_hwnd else {
                self.unhook_shell_hooks();
                return;
            };
            let sh_raw = sh.0 as isize;
            let tr_raw = tray_hwnd.map(|t| t.0 as isize).unwrap_or(0);
            let mut shell_pid: u32 = 0;
            let shell_tid = unsafe { GetWindowThreadProcessId(sh, Some(&mut shell_pid)) };

            if self.hooked_shell_hwnd != sh_raw || self.hooked_shell_tid != shell_tid {
                self.unhook_shell_hooks();
                if shell_pid != 0 && shell_tid != 0 {
                    unsafe {
                        self.shell_show_hide_hook = SetWinEventHook(
                            EVENT_OBJECT_SHOW,
                            EVENT_OBJECT_HIDE,
                            None,
                            Some(win_event_proc),
                            shell_pid,
                            shell_tid,
                            WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS,
                        );
                        self.shell_loc_hook = SetWinEventHook(
                            EVENT_OBJECT_LOCATIONCHANGE,
                            EVENT_OBJECT_LOCATIONCHANGE,
                            None,
                            Some(win_event_proc),
                            shell_pid,
                            shell_tid,
                            WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS,
                        );
                    }
                    self.hooked_shell_hwnd = sh_raw;
                    self.hooked_shell_tid = shell_tid;
                }
            }
            WATCHED_SHELL_HWND.store(sh_raw, Ordering::Release);
            WATCHED_TRAY_HWND.store(tr_raw, Ordering::Release);
        }

        fn free_fonts(&mut self) {
            unsafe {
                for font in [
                    &mut self.font_speed,
                    &mut self.font_arrow,
                    &mut self.font_label,
                    &mut self.font_total,
                ] {
                    if !font.is_invalid() {
                        let _ = DeleteObject((*font).into());
                        *font = HFONT::default();
                    }
                }
            }
        }

        fn ensure_fonts(&mut self, dpi: u32) {
            if self.last_dpi == dpi && !self.font_speed.is_invalid() {
                return;
            }
            self.free_fonts();
            self.last_dpi = dpi;
            let scale = dpi as f32 / 96.0;
            let speed_h = -((11.5 * scale).round() as i32).max(9);
            let arrow_h = -((11.5 * scale).round() as i32).max(9);
            let label_h = -((10.0 * scale).round() as i32).max(8);
            let total_h = -((11.5 * scale).round() as i32).max(9);

            unsafe {
                self.font_speed = make_segoe_font(speed_h, FW_NORMAL.0 as i32);
                self.font_arrow = make_segoe_font(arrow_h, FW_SEMIBOLD.0 as i32);
                self.font_label = make_segoe_font(label_h, FW_NORMAL.0 as i32);
                self.font_total = make_segoe_font(total_h, FW_SEMIBOLD.0 as i32);
            }
        }
    }

    impl Drop for WidgetWindowState {
        fn drop(&mut self) {
            self.free_fonts();
        }
    }

    unsafe fn make_segoe_font(height: i32, weight: i32) -> HFONT {
        CreateFontW(
            height,
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            DEFAULT_CHARSET,
            OUT_TT_PRECIS,
            CLIP_DEFAULT_PRECIS,
            ANTIALIASED_QUALITY,
            (DEFAULT_PITCH.0 | FF_DONTCARE.0) as u32,
            w!("Segoe UI"),
        )
    }

    fn to_wide_vec(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn is_light_taskbar() -> bool {
        let mut val: u32 = 0;
        let mut size: u32 = std::mem::size_of::<u32>() as u32;
        let status = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                w!("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"),
                w!("SystemUsesLightTheme"),
                RRF_RT_REG_DWORD,
                None,
                Some((&mut val as *mut u32).cast::<c_void>()),
                Some(&mut size),
            )
        };
        if status.0 == 0 {
            val != 0
        } else {
            false
        }
    }

    fn get_effective_dpi(hwnd: HWND) -> u32 {
        unsafe {
            let dpi = GetDpiForWindow(hwnd);
            if dpi >= 72 {
                return dpi;
            }
            let dc = GetDC(None);
            if !dc.is_invalid() {
                let log_y = GetDeviceCaps(Some(dc), LOGPIXELSY);
                let _ = ReleaseDC(None, dc);
                if log_y >= 72 {
                    return log_y as u32;
                }
            }
        }
        96
    }

    fn rect_to_i32(r: RECT) -> RectI32 {
        RectI32 {
            left: r.left,
            top: r.top,
            right: r.right,
            bottom: r.bottom,
        }
    }

    unsafe extern "system" fn win_event_proc(
        _hook: HWINEVENTHOOK,
        event: u32,
        hwnd: HWND,
        id_object: i32,
        id_child: i32,
        _id_event_thread: u32,
        _dwms_event_time: u32,
    ) {
        let target_raw = WIDGET_HWND_RAW.load(Ordering::Acquire);
        if target_raw == 0 {
            return;
        }
        let relevant = if event == EVENT_SYSTEM_FOREGROUND {
            true
        } else {
            if id_object != OBJID_WINDOW.0 || id_child != 0 {
                return;
            }
            let h_raw = hwnd.0 as isize;
            h_raw != 0
                && (h_raw == WATCHED_SHELL_HWND.load(Ordering::Acquire)
                    || h_raw == WATCHED_TRAY_HWND.load(Ordering::Acquire))
        };
        if !relevant {
            return;
        }
        if !SHELL_EVENT_PENDING.swap(true, Ordering::AcqRel) {
            let _ = PostMessageW(
                Some(HWND(target_raw as *mut c_void)),
                WM_APP_SHELL_EVENT,
                WPARAM(0),
                LPARAM(0),
            );
        }
    }

    fn has_topmost_style(hwnd: HWND) -> bool {
        unsafe { (GetWindowLongW(hwnd, GWL_EXSTYLE) as u32 & WS_EX_TOPMOST.0) != 0 }
    }

    /// Returns `true` iff `a` appears strictly above `b` in the Win32 Z-order.
    /// (`GW_HWNDNEXT` walks from top/front toward bottom/back.)
    fn is_hwnd_above(a: HWND, b: HWND) -> bool {
        if a.is_invalid() || b.is_invalid() || a == b {
            return false;
        }
        let mut cur = unsafe { GetWindow(a, GW_HWNDNEXT) }.ok();
        let mut steps = 0usize;
        while let Some(h) = cur {
            if h.is_invalid() {
                break;
            }
            if h == b {
                return true;
            }
            steps += 1;
            if steps >= ZORDER_WALK_LIMIT {
                break;
            }
            cur = unsafe { GetWindow(h, GW_HWNDNEXT) }.ok();
        }
        false
    }

    fn ensure_widget_above_shell(
        hwnd: HWND,
        shell_hwnd: HWND,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        moved_or_resized: bool,
        need_show: bool,
    ) {
        let actually_visible = unsafe { IsWindowVisible(hwnd).as_bool() };
        let above_shell = is_hwnd_above(hwnd, shell_hwnd);
        let topmost = has_topmost_style(hwnd);

        if !need_show && actually_visible && above_shell && topmost && !moved_or_resized {
            return;
        }

        let pos_flags = if moved_or_resized {
            SET_WINDOW_POS_FLAGS(0)
        } else {
            SWP_NOMOVE | SWP_NOSIZE
        };

        // Place right above `shell_hwnd` (below Start Menu / Tray Overflow / Action Center flyouts).
        let prev = unsafe { GetWindow(shell_hwnd, GW_HWNDPREV) }
            .ok()
            .filter(|p| !p.is_invalid());
        let insert_after = match prev {
            Some(p) if p == hwnd && topmost => None,
            Some(p) if p != hwnd && has_topmost_style(p) => Some(p),
            _ => Some(HWND_TOPMOST),
        };
        let z_flags = if insert_after.is_none() {
            SWP_NOZORDER
        } else {
            SET_WINDOW_POS_FLAGS(0)
        };

        unsafe {
            let _ = SetWindowPos(
                hwnd,
                insert_after,
                x,
                y,
                w,
                h,
                SWP_NOACTIVATE | SWP_SHOWWINDOW | pos_flags | z_flags,
            );
            // If `prev` raced or failed to place us above `shell_hwnd`, promote cleanly to HWND_TOPMOST.
            if !is_hwnd_above(hwnd, shell_hwnd) || !has_topmost_style(hwnd) {
                let _ = SetWindowPos(
                    hwnd,
                    Some(HWND_TOPMOST),
                    x,
                    y,
                    w,
                    h,
                    SWP_NOACTIVATE | SWP_SHOWWINDOW | pos_flags,
                );
            }
        }
    }

    fn hide_widget(hwnd: HWND, state_rc: &RefCell<WidgetWindowState>) {
        let should_hide = match state_rc.try_borrow() {
            Ok(st) => {
                if st.destroyed {
                    return;
                }
                st.visible || unsafe { IsWindowVisible(hwnd).as_bool() }
            }
            Err(_) => return,
        };
        if should_hide {
            unsafe {
                let _ = ShowWindow(hwnd, SW_HIDE);
            }
        }
        if let Ok(mut st) = state_rc.try_borrow_mut() {
            st.visible = false;
            st.hovered = false;
            st.tracking_leave = false;
        }
    }

    fn is_fullscreen_covering_monitor(widget_hwnd: HWND, shell_hwnd: HWND, mon: RectI32) -> bool {
        unsafe {
            let fg = GetForegroundWindow();
            if fg.is_invalid() || fg == widget_hwnd || fg == shell_hwnd {
                return false;
            }
            if !IsWindowVisible(fg).as_bool() {
                return false;
            }

            let mut class_buf = [0u16; 96];
            let len = GetClassNameW(fg, &mut class_buf);
            if len > 0 {
                let cls = String::from_utf16_lossy(&class_buf[..len as usize]);
                if matches!(
                    cls.as_str(),
                    "Shell_TrayWnd"
                        | "Shell_SecondaryTrayWnd"
                        | "Progman"
                        | "WorkerW"
                        | "NotifyIconOverflowWindow"
                        | "Windows.UI.Core.CoreWindow"
                        | "XamlExplorerHostIslandWindow"
                ) {
                    return false;
                }
            }

            let shell_is_above_fg = is_hwnd_above(shell_hwnd, fg);
            if shell_is_above_fg {
                return false;
            }

            let quns_fullscreen = SHQueryUserNotificationState()
                .map(|s| s == QUNS_RUNNING_D3D_FULL_SCREEN || s == QUNS_PRESENTATION_MODE)
                .unwrap_or(false);
            let fg_covers_monitor = {
                let mut fg_rect = RECT::default();
                GetWindowRect(fg, &mut fg_rect).is_ok()
                    && fg_rect.left <= mon.left
                    && fg_rect.top <= mon.top
                    && fg_rect.right >= mon.right
                    && fg_rect.bottom >= mon.bottom
            };
            let fg_is_above_shell = fg_covers_monitor && is_hwnd_above(fg, shell_hwnd);

            should_hide_for_fullscreen(
                shell_is_above_fg,
                fg_is_above_shell,
                fg_covers_monitor,
                quns_fullscreen,
            )
        }
    }

    fn measure_text_width(hdc: HDC, font: HFONT, text: &str, rtl: bool) -> i32 {
        if text.is_empty() {
            return 0;
        }
        let mut wide = to_wide_vec(text);
        let mut rc = RECT {
            left: 0,
            top: 0,
            right: 1000,
            bottom: 100,
        };
        let mut flags = DT_SINGLELINE | DT_NOPREFIX | DT_CALCRECT;
        if rtl {
            flags |= DT_RTLREADING;
        }
        unsafe {
            let old = SelectObject(hdc, font.into());
            DrawTextW(hdc, &mut wide, &mut rc, flags);
            let _ = SelectObject(hdc, old);
        }
        (rc.right - rc.left).max(0)
    }

    fn sdf_rounded_rect(px: f32, py: f32, w: f32, h: f32, r: f32) -> f32 {
        let hx = w * 0.5;
        let hy = h * 0.5;
        let qx = (px - hx).abs() - (hx - r);
        let qy = (py - hy).abs() - (hy - r);
        let ox = qx.max(0.0);
        let oy = qy.max(0.0);
        (ox * ox + oy * oy).sqrt() + qx.max(qy).min(0.0) - r
    }

    /// Draws the subtle rounded background/border pill (or invisible alpha=1 hit-test surface when idle).
    fn draw_pill_background(
        dst: &mut DibSurface,
        light_taskbar: bool,
        hovered: bool,
        dragging: bool,
        scale: f32,
        divider_x: Option<i32>,
    ) {
        let w = dst.width;
        let h = dst.height;
        let pixels = dst.pixels_mut();
        let radius = (6.0 * scale).clamp(4.0, 10.0);
        let pad = 1.0_f32;
        let (fill_rgb, fill_a, border_a) = if dragging {
            if light_taskbar {
                ((0u8, 0u8, 0u8), 30.0_f32, 62.0_f32)
            } else {
                ((255u8, 255u8, 255u8), 48.0_f32, 86.0_f32)
            }
        } else if hovered {
            if light_taskbar {
                ((0u8, 0u8, 0u8), 18.0_f32, 34.0_f32)
            } else {
                ((255u8, 255u8, 255u8), 30.0_f32, 52.0_f32)
            }
        } else {
            ((0u8, 0u8, 0u8), 0.0_f32, 0.0_f32)
        };

        let active_pill = hovered || dragging;
        let wf = (w as f32) - pad * 2.0;
        let hf = (h as f32) - pad * 2.0;

        for y in 0..h {
            let row_off = (y as usize) * (w as usize) * 4;
            let py = (y as f32) + 0.5 - pad;
            for x in 0..w {
                let idx = row_off + (x as usize) * 4;
                if !active_pill {
                    // Alpha=1 ensures Windows routes mouse hit-testing across the entire widget bounds.
                    pixels[idx] = 0;
                    pixels[idx + 1] = 0;
                    pixels[idx + 2] = 0;
                    pixels[idx + 3] = 1;
                    continue;
                }
                let px = (x as f32) + 0.5 - pad;
                let d = sdf_rounded_rect(px, py, wf, hf, radius);
                let fill_cov = (0.5 - d).clamp(0.0, 1.0);
                let border_cov = (1.0 - (d + 0.5).abs()).clamp(0.0, 1.0) * fill_cov;
                let alpha = (fill_cov * fill_a + border_cov * border_a)
                    .round()
                    .clamp(1.0, 255.0) as u8;
                let pm_r = ((fill_rgb.0 as u32) * (alpha as u32) + 127) / 255;
                let pm_g = ((fill_rgb.1 as u32) * (alpha as u32) + 127) / 255;
                let pm_b = ((fill_rgb.2 as u32) * (alpha as u32) + 127) / 255;
                pixels[idx] = pm_b as u8;
                pixels[idx + 1] = pm_g as u8;
                pixels[idx + 2] = pm_r as u8;
                pixels[idx + 3] = alpha;
            }
        }

        if let Some(dx) = divider_x {
            if dx > 1 && dx < w - 1 {
                let div_top = ((7.0 * scale).round() as i32).max(4);
                let div_bot = (h - div_top).max(div_top + 1);
                let (dr, dg, db, da) = if light_taskbar {
                    (0u32, 0u32, 0u32, 34u32)
                } else {
                    (255u32, 255u32, 255u32, 42u32)
                };
                let inv_a = 255 - da;
                let sr_r = (dr * da + 127) / 255;
                let sr_g = (dg * da + 127) / 255;
                let sr_b = (db * da + 127) / 255;
                for y in div_top..div_bot {
                    let idx = ((y as usize) * (w as usize) + (dx as usize)) * 4;
                    let db0 = pixels[idx] as u32;
                    let dg0 = pixels[idx + 1] as u32;
                    let dr0 = pixels[idx + 2] as u32;
                    let da0 = pixels[idx + 3] as u32;
                    pixels[idx] = (sr_b + (db0 * inv_a + 127) / 255).min(255) as u8;
                    pixels[idx + 1] = (sr_g + (dg0 * inv_a + 127) / 255).min(255) as u8;
                    pixels[idx + 2] = (sr_r + (dr0 * inv_a + 127) / 255).min(255) as u8;
                    pixels[idx + 3] = (da + (da0 * inv_a + 127) / 255).min(255) as u8;
                }
            }
        }
    }

    /// Renders white text onto the black scratch DIB and Porter-Duff composites it onto `dst` in `color`.
    #[allow(clippy::too_many_arguments)]
    fn composite_text(
        dst: &mut DibSurface,
        txt: &mut DibSurface,
        font: HFONT,
        text: &str,
        mut rect: RECT,
        align_right: bool,
        rtl_reading: bool,
        color: (u8, u8, u8),
    ) {
        if text.is_empty() {
            return;
        }
        txt.clear();
        let mut wide = to_wide_vec(text);
        let mut flags = DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX;
        flags |= if align_right { DT_RIGHT } else { DT_LEFT };
        if rtl_reading {
            flags |= DT_RTLREADING;
        }

        unsafe {
            let old = SelectObject(txt.hdc, font.into());
            let _ = SetBkMode(txt.hdc, TRANSPARENT);
            let _ = SetTextColor(txt.hdc, COLORREF(0x00FF_FFFF));
            DrawTextW(txt.hdc, &mut wide, &mut rect, flags);
            let _ = SelectObject(txt.hdc, old);
        }

        let w = dst.width;
        let h = dst.height;
        let src = txt.pixels_mut();
        let dst_px = dst.pixels_mut();
        let (cr, cg, cb) = (color.0 as u32, color.1 as u32, color.2 as u32);
        let x0 = rect.left.clamp(0, w);
        let x1 = rect.right.clamp(0, w);
        let y0 = rect.top.clamp(0, h);
        let y1 = rect.bottom.clamp(0, h);

        for y in y0..y1 {
            let row_off = (y as usize) * (w as usize) * 4;
            for x in x0..x1 {
                let idx = row_off + (x as usize) * 4;
                let a = src[idx].max(src[idx + 1]).max(src[idx + 2]) as u32;
                if a == 0 {
                    continue;
                }
                let inv_a = 255 - a;
                let sr_r = (cr * a + 127) / 255;
                let sr_g = (cg * a + 127) / 255;
                let sr_b = (cb * a + 127) / 255;

                let db = dst_px[idx] as u32;
                let dg = dst_px[idx + 1] as u32;
                let dr = dst_px[idx + 2] as u32;
                let da = dst_px[idx + 3] as u32;

                dst_px[idx] = (sr_b + (db * inv_a + 127) / 255).min(255) as u8;
                dst_px[idx + 1] = (sr_g + (dg * inv_a + 127) / 255).min(255) as u8;
                dst_px[idx + 2] = (sr_r + (dr * inv_a + 127) / 255).min(255) as u8;
                dst_px[idx + 3] = (a + (da * inv_a + 127) / 255).min(255) as u8;
            }
        }
    }

    fn total_label(metric: &str, locale: &str) -> &'static str {
        if locale == "ar" {
            match metric {
                "session" => "الجلسة:",
                "month" => "الشهر:",
                _ => "اليوم:",
            }
        } else {
            match metric {
                "session" => "Session:",
                "month" => "Month:",
                _ => "Today:",
            }
        }
    }

    struct LayoutMetrics {
        win_w: i32,
        win_h: i32,
        pad_x: i32,
        pad_y: i32,
        arrow_w: i32,
        speed_col_w: i32,
        total_col_w: i32,
        col_gap: i32,
        divider_x: Option<i32>,
    }

    fn compute_layout(
        state: &mut WidgetWindowState,
        cfg: &TaskbarWidgetConfig,
        shell_thickness: i32,
        dpi: u32,
        up_text: &str,
        down_text: &str,
        total_lbl: &str,
        total_val: &str,
    ) -> LayoutMetrics {
        state.ensure_fonts(dpi);
        let scale = dpi as f32 / 96.0;
        let pad_x = (9.0 * scale).round() as i32;
        let pad_y = (3.0 * scale).round() as i32;
        let col_gap = (12.0 * scale).round() as i32;

        let min_h = (22.0 * scale).round() as i32;
        let max_h = (44.0 * scale).round() as i32;
        let win_h = (shell_thickness - (6.0 * scale).round() as i32)
            .clamp(min_h, max_h)
            .min((shell_thickness - 2).max(20));

        let dc = state.txt_dib.as_ref().map(|d| d.hdc).unwrap_or_default();
        let arrow_w = if !dc.is_invalid() {
            measure_text_width(dc, state.font_arrow, "↑:", false)
                .max(measure_text_width(dc, state.font_arrow, "↓:", false))
                + (3.0 * scale).round() as i32
        } else {
            (16.0 * scale).round() as i32
        };

        let sample_speed_w = if !dc.is_invalid() {
            measure_text_width(dc, state.font_speed, "999.9 KB/s", false)
                .max(measure_text_width(dc, state.font_speed, up_text, false))
                .max(measure_text_width(dc, state.font_speed, down_text, false))
        } else {
            (64.0 * scale).round() as i32
        };
        let speed_col_w = arrow_w + sample_speed_w + (2.0 * scale).round() as i32;

        let rtl = cfg.locale == "ar";
        let (total_col_w, win_w, divider_x) = if cfg.show_total {
            let lbl_w = if !dc.is_invalid() {
                measure_text_width(dc, state.font_label, total_lbl, rtl)
            } else {
                (52.0 * scale).round() as i32
            };
            let val_w = if !dc.is_invalid() {
                measure_text_width(dc, state.font_total, "999.99 MB", false)
                    .max(measure_text_width(dc, state.font_total, total_val, false))
            } else {
                (64.0 * scale).round() as i32
            };
            let tw = lbl_w.max(val_w) + (2.0 * scale).round() as i32;
            let total_w = pad_x + speed_col_w + col_gap + tw + pad_x;
            let div_x = if rtl {
                pad_x + tw + col_gap / 2
            } else {
                pad_x + speed_col_w + col_gap / 2
            };
            (tw, total_w, Some(div_x))
        } else {
            (0, pad_x + speed_col_w + pad_x, None)
        };

        LayoutMetrics {
            win_w,
            win_h,
            pad_x,
            pad_y,
            arrow_w,
            speed_col_w,
            total_col_w,
            col_gap,
            divider_x,
        }
    }

    fn render_and_present(
        hwnd: HWND,
        state_rc: &RefCell<WidgetWindowState>,
        data: &SharedWidgetData,
        layout: &LayoutMetrics,
    ) {
        let cfg = &data.config;
        let dpi = get_effective_dpi(hwnd);
        let scale = dpi as f32 / 96.0;
        let up_text = format_speed_rate_with(
            data.upload_bps,
            &cfg.speed_unit,
            &cfg.unit_mode,
            cfg.fixed_width,
        );
        let down_text = format_speed_rate_with(
            data.download_bps,
            &cfg.speed_unit,
            &cfg.unit_mode,
            cfg.fixed_width,
        );
        let total_raw = match cfg.metric.as_str() {
            "session" => data.total_session_bytes,
            "month" => data.total_month_bytes,
            _ => data.total_today_bytes,
        };
        let total_lbl = total_label(&cfg.metric, &cfg.locale);
        let total_val = append_sys_metrics(format_total_bytes(total_raw), cfg.show_cpu, cfg.show_ram);
        let rtl = cfg.locale == "ar";

        let (
            mut dst,
            mut txt,
            font_arrow,
            font_speed,
            font_label,
            font_total,
            x,
            y,
            light_taskbar,
            hovered,
            dragging,
        ) = {
            let Ok(mut state) = state_rc.try_borrow_mut() else {
                return;
            };
            if state.destroyed {
                return;
            }
            let (Some(d), Some(t)) = (state.dst_dib.take(), state.txt_dib.take()) else {
                return;
            };
            state.width = layout.win_w;
            state.height = layout.win_h;
            (
                d,
                t,
                state.font_arrow,
                state.font_speed,
                state.font_label,
                state.font_total,
                state.x,
                state.y,
                state.light_taskbar,
                state.hovered,
                state.dragging,
            )
        };

        if !dst.ensure_size(layout.win_w, layout.win_h)
            || !txt.ensure_size(layout.win_w, layout.win_h)
        {
            if let Ok(mut state) = state_rc.try_borrow_mut() {
                if !state.destroyed {
                    state.dst_dib = Some(dst);
                    state.txt_dib = Some(txt);
                }
            }
            return;
        }

        let (up_color, down_color, primary_color, label_color) = if light_taskbar {
            (
                (4u8, 120u8, 87u8),   // #047857
                (3u8, 105u8, 161u8),  // #0369A1
                (24u8, 24u8, 27u8),   // #18181B
                (63u8, 63u8, 70u8),   // #3F3F46
            )
        } else {
            (
                (110u8, 231u8, 183u8), // #6EE7B7
                (125u8, 211u8, 252u8), // #7DD3FC
                (248u8, 250u8, 252u8), // #F8FAFC
                (203u8, 213u8, 225u8), // #CBD5E1
            )
        };

        draw_pill_background(
            &mut dst,
            light_taskbar,
            hovered,
            dragging,
            scale,
            layout.divider_x,
        );

        let inner_h = (layout.win_h - layout.pad_y * 2).max(2);
        let row_h = inner_h / 2;
        let top_y = layout.pad_y;
        let bot_y = top_y + row_h;

        let speed_x = if cfg.show_total && rtl {
            layout.pad_x + layout.total_col_w + layout.col_gap
        } else {
            layout.pad_x
        };
        let total_x = if rtl {
            layout.pad_x
        } else {
            layout.pad_x + layout.speed_col_w + layout.col_gap
        };

        // Column 1: download (top) / upload (bottom) arrows + rates (always crisp LTR reading for units).
        composite_text(
            &mut dst,
            &mut txt,
            font_arrow,
            "↓:",
            RECT {
                left: speed_x,
                top: top_y,
                right: speed_x + layout.arrow_w,
                bottom: bot_y,
            },
            false,
            false,
            down_color,
        );
        composite_text(
            &mut dst,
            &mut txt,
            font_speed,
            &down_text,
            RECT {
                left: speed_x + layout.arrow_w,
                top: top_y,
                right: speed_x + layout.speed_col_w,
                bottom: bot_y,
            },
            true,
            false,
            primary_color,
        );

        composite_text(
            &mut dst,
            &mut txt,
            font_arrow,
            "↑:",
            RECT {
                left: speed_x,
                top: bot_y,
                right: speed_x + layout.arrow_w,
                bottom: top_y + inner_h,
            },
            false,
            false,
            up_color,
        );
        composite_text(
            &mut dst,
            &mut txt,
            font_speed,
            &up_text,
            RECT {
                left: speed_x + layout.arrow_w,
                top: bot_y,
                right: speed_x + layout.speed_col_w,
                bottom: top_y + inner_h,
            },
            true,
            false,
            primary_color,
        );

        if cfg.show_sparkline {
            let max_bps = data.upload_bps.max(data.download_bps).max(1) as f32;
            let bar_h = (2.0 * scale).round().max(1.0) as i32;
            let w = layout.win_w;
            let h = layout.win_h;
            let dl_w = ((w as f32 - 8.0) * (data.download_bps as f32 / max_bps).clamp(0.0, 1.0)) as i32;
            let y_bar = (h - bar_h - 2).max(0);
            if dl_w > 0 && w > 8 {
                let x0 = 4;
                let x1 = (x0 + dl_w).min(w - 4);
                let col = if light_taskbar { (16u8, 185u8, 129u8, 170u8) } else { (52u8, 211u8, 153u8, 190u8) };
                let pixels = dst.pixels_mut();
                for yy in y_bar..(y_bar + bar_h).min(h) {
                    let row = (yy as usize) * (w as usize);
                    for xx in x0..x1 {
                        let idx = (row + xx as usize) * 4;
                        if idx + 3 < pixels.len() {
                            let a = col.3 as u32;
                            let inv = 255 - a;
                            pixels[idx] = ((col.2 as u32 * a + pixels[idx] as u32 * inv) / 255) as u8;
                            pixels[idx + 1] = ((col.1 as u32 * a + pixels[idx + 1] as u32 * inv) / 255) as u8;
                            pixels[idx + 2] = ((col.0 as u32 * a + pixels[idx + 2] as u32 * inv) / 255) as u8;
                            pixels[idx + 3] = pixels[idx + 3].max(col.3);
                        }
                    }
                }
            }
        }

        // Column 2: optional cumulative total readout.
        if cfg.show_total {
            composite_text(
                &mut dst,
                &mut txt,
                font_label,
                total_lbl,
                RECT {
                    left: total_x,
                    top: top_y,
                    right: total_x + layout.total_col_w,
                    bottom: bot_y,
                },
                rtl,
                rtl,
                label_color,
            );
            composite_text(
                &mut dst,
                &mut txt,
                font_total,
                &total_val,
                RECT {
                    left: total_x,
                    top: bot_y,
                    right: total_x + layout.total_col_w,
                    bottom: top_y + inner_h,
                },
                rtl,
                false,
                primary_color,
            );
        }

        let pt_dst = POINT { x, y };
        let sz = SIZE {
            cx: layout.win_w,
            cy: layout.win_h,
        };
        let pt_src = POINT { x: 0, y: 0 };
        let blend = BLENDFUNCTION {
            BlendOp: AC_SRC_OVER_U8,
            BlendFlags: 0,
            SourceConstantAlpha: 255,
            AlphaFormat: AC_SRC_ALPHA_U8,
        };

        // Call UpdateLayeredWindow with no RefCell borrow held in case Windows re-enters wnd_proc.
        unsafe {
            let _ = UpdateLayeredWindow(
                hwnd,
                None,
                Some(&pt_dst),
                Some(&sz),
                Some(dst.hdc),
                Some(&pt_src),
                COLORREF(0),
                Some(&blend),
                ULW_ALPHA,
            );
        }

        if let Ok(mut state) = state_rc.try_borrow_mut() {
            if !state.destroyed {
                state.dst_dib = Some(dst);
                state.txt_dib = Some(txt);
            }
        }
    }

    fn reanchor_and_paint(
        hwnd: HWND,
        state_rc: &RefCell<WidgetWindowState>,
        force_repaint: bool,
    ) {
        let (dragging, menu_open, needs_paint, prev_height) = {
            let Ok(mut state) = state_rc.try_borrow_mut() else {
                return;
            };
            if state.destroyed {
                return;
            }
            if force_repaint {
                state.needs_paint = true;
            }
            (
                state.dragging,
                state.menu_open,
                state.needs_paint,
                state.height,
            )
        };

        if dragging || menu_open {
            // While dragging/in-menu, only repaint in place when needed without snapping back to anchor.
            if !needs_paint {
                return;
            }
            let data = lock_shared().clone();
            let dpi = get_effective_dpi(hwnd);
            let up_text = format_speed_rate_with(
                data.upload_bps,
                &data.config.speed_unit,
                &data.config.unit_mode,
                data.config.fixed_width,
            );
            let down_text = format_speed_rate_with(
                data.download_bps,
                &data.config.speed_unit,
                &data.config.unit_mode,
                data.config.fixed_width,
            );
            let total_raw = match data.config.metric.as_str() {
                "session" => data.total_session_bytes,
                "month" => data.total_month_bytes,
                _ => data.total_today_bytes,
            };
            let total_val_fmt = append_sys_metrics(
                format_total_bytes(total_raw),
                data.config.show_cpu,
                data.config.show_ram,
            );
            let layout = {
                let Ok(mut state) = state_rc.try_borrow_mut() else {
                    return;
                };
                if state.destroyed {
                    return;
                }
                compute_layout(
                    &mut state,
                    &data.config,
                    prev_height + ((6.0 * (dpi as f32 / 96.0)).round() as i32),
                    dpi,
                    &up_text,
                    &down_text,
                    total_label(&data.config.metric, &data.config.locale),
                    &total_val_fmt,
                )
            };
            render_and_present(hwnd, state_rc, &data, &layout);
            if let Ok(mut state) = state_rc.try_borrow_mut() {
                if !state.destroyed {
                    state.needs_paint = false;
                }
            }
            return;
        }

        let data = lock_shared().clone();
        if !data.config.enabled {
            if let Ok(mut state) = state_rc.try_borrow_mut() {
                state.teardown_tracking(hwnd);
            }
            hide_widget(hwnd, state_rc);
            return;
        }

        // Auto-hide the widget cleanly whenever no physical network (Wi-Fi/Ethernet/Mobile) is connected
        // and the user has `auto_hide_offline` enabled.
        if data.config.auto_hide_offline && !data.online {
            hide_widget(hwnd, state_rc);
            return;
        }

        // Apply click-through (WS_EX_TRANSPARENT) style dynamically whenever config updates.
        unsafe {
            let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
            let want = WS_EX_TRANSPARENT.0 as isize;
            let next_ex = if data.config.click_through {
                ex | want
            } else {
                ex & !want
            };
            if next_ex != ex {
                SetWindowLongPtrW(hwnd, GWL_EXSTYLE, next_ex);
            }
        }

        let shell_hwnd_opt = unsafe { FindWindowW(w!("Shell_TrayWnd"), None) }
            .ok()
            .filter(|h| !h.is_invalid() && unsafe { IsWindow(Some(*h)).as_bool() })
            .or_else(|| {
                if data.config.multi_monitor {
                    unsafe { FindWindowW(w!("Shell_SecondaryTrayWnd"), None) }
                        .ok()
                        .filter(|h| !h.is_invalid() && unsafe { IsWindow(Some(*h)).as_bool() })
                } else {
                    None
                }
            });
        let tray_hwnd_opt = shell_hwnd_opt.and_then(|sh| {
            unsafe { FindWindowExW(Some(sh), None, w!("TrayNotifyWnd"), None) }
                .ok()
                .filter(|h| !h.is_invalid())
        });

        if let Ok(mut state) = state_rc.try_borrow_mut() {
            if state.destroyed {
                return;
            }
            state.ensure_tracking(hwnd, shell_hwnd_opt, tray_hwnd_opt);
        } else {
            return;
        }

        let Some(shell_hwnd) = shell_hwnd_opt else {
            hide_widget(hwnd, state_rc);
            return;
        };

        if unsafe { !IsWindowVisible(shell_hwnd).as_bool() } {
            hide_widget(hwnd, state_rc);
            return;
        }

        let mut shell_rect_raw = RECT::default();
        if unsafe { GetWindowRect(shell_hwnd, &mut shell_rect_raw).is_err() } {
            return;
        }
        let shell_rect = rect_to_i32(shell_rect_raw);

        let monitor = unsafe { MonitorFromWindow(shell_hwnd, MONITOR_DEFAULTTONEAREST) };
        let mut mi = MONITORINFO {
            cbSize: std::mem::size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        let mon_rect = if unsafe { GetMonitorInfoW(monitor, &mut mi).as_bool() } {
            rect_to_i32(mi.rcMonitor)
        } else {
            shell_rect
        };

        // Critical Windows 10/11 auto-hide check: hidden taskbars stay WS_VISIBLE while sliding off-screen.
        // When floating_mode is enabled, keep the floating widget visible over the desktop.
        if !data.config.floating_mode && !is_taskbar_revealed(shell_rect, mon_rect) {
            hide_widget(hwnd, state_rc);
            return;
        }

        if !data.config.floating_mode && is_fullscreen_covering_monitor(hwnd, shell_hwnd, mon_rect) {
            hide_widget(hwnd, state_rc);
            return;
        }

        let tray_rect = tray_hwnd_opt
            .and_then(|tray_hwnd| {
                let mut r = RECT::default();
                unsafe { GetWindowRect(tray_hwnd, &mut r).ok().map(|()| rect_to_i32(r)) }
            })
            .filter(|tr| {
                tr.width() > 0
                    && tr.height() > 0
                    && rect_intersection(*tr, shell_rect).is_some()
            });

        let dpi = get_effective_dpi(shell_hwnd);
        let scale = dpi as f32 / 96.0;
        let shell_thickness = shell_rect.width().min(shell_rect.height()).max(24);

        let up_text = format_speed_rate_with(
            data.upload_bps,
            &data.config.speed_unit,
            &data.config.unit_mode,
            data.config.fixed_width,
        );
        let down_text = format_speed_rate_with(
            data.download_bps,
            &data.config.speed_unit,
            &data.config.unit_mode,
            data.config.fixed_width,
        );
        let total_raw = match data.config.metric.as_str() {
            "session" => data.total_session_bytes,
            "month" => data.total_month_bytes,
            _ => data.total_today_bytes,
        };
        let total_val_fmt = append_sys_metrics(
            format_total_bytes(total_raw),
            data.config.show_cpu,
            data.config.show_ram,
        );
        let gap = (6.0 * scale).round() as i32;

        let (layout, x, y, moved, resized, need_show, should_paint) = {
            let Ok(mut state) = state_rc.try_borrow_mut() else {
                return;
            };
            if state.destroyed {
                return;
            }
            let layout = compute_layout(
                &mut state,
                &data.config,
                shell_thickness,
                dpi,
                &up_text,
                &down_text,
                total_label(&data.config.metric, &data.config.locale),
                &total_val_fmt,
            );
            let (x, y) = compute_taskbar_anchor(
                shell_rect,
                tray_rect,
                mon_rect,
                layout.win_w,
                layout.win_h,
                gap,
                data.config.offset_x,
                data.config.offset_y,
            );
            let resized = layout.win_w != state.width || layout.win_h != state.height;
            let moved = x != state.x || y != state.y;
            let need_show = !state.visible || unsafe { !IsWindowVisible(hwnd).as_bool() };
            state.x = x;
            state.y = y;
            let should_paint = state.needs_paint || resized || need_show;
            (layout, x, y, moved, resized, need_show, should_paint)
        };

        if should_paint {
            render_and_present(hwnd, state_rc, &data, &layout);
            if let Ok(mut state) = state_rc.try_borrow_mut() {
                if !state.destroyed {
                    state.needs_paint = false;
                }
            }
        }

        if state_rc.try_borrow().map(|s| s.destroyed).unwrap_or(true) {
            return;
        }

        // SetWindowPos may synchronously re-enter wnd_proc; keep zero RefCell borrows held across it.
        ensure_widget_above_shell(
            hwnd,
            shell_hwnd,
            x,
            y,
            layout.win_w,
            layout.win_h,
            moved || resized,
            need_show,
        );

        if let Ok(mut state) = state_rc.try_borrow_mut() {
            if !state.destroyed {
                state.visible = true;
            }
        }
    }

    fn emit_config_changed(next_cfg: TaskbarWidgetConfig) {
        let clean = sanitize_config(next_cfg);
        let (app_opt, tray_opt, enabled_changed) = {
            let mut g = lock_shared();
            let ec = g.config.enabled != clean.enabled;
            g.config = clean.clone();
            (g.app.clone(), if ec { g.tray_state.clone() } else { None }, ec)
        };
        if enabled_changed {
            if let Some(tray) = tray_opt {
                tray.update_taskbar_widget_enabled(clean.enabled);
            }
        }
        if let Some(app) = app_opt {
            let _ = app.emit("netlock://taskbar-widget-changed", &clean);
        }
    }

    fn show_context_menu(hwnd: HWND, state_rc: &RefCell<WidgetWindowState>) {
        let cfg = lock_shared().config.clone();
        let is_ar = cfg.locale == "ar";

        let menu = match unsafe { CreatePopupMenu() } {
            Ok(m) if !m.is_invalid() => m,
            _ => return,
        };

        let append = |flags, id: usize, label: &str| {
            let wide = to_wide_null(label);
            unsafe {
                let _ = AppendMenuW(menu, flags, id, PCWSTR(wide.as_ptr()));
            }
        };

        append(
            MF_STRING,
            MENU_OPEN_DASHBOARD,
            if is_ar { "فتح لوحة التحكم" } else { "Open Dashboard" },
        );
        unsafe {
            let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
        }

        let today_flags = if cfg.metric == "today" {
            MF_STRING | MF_CHECKED
        } else {
            MF_STRING
        };
        let session_flags = if cfg.metric == "session" {
            MF_STRING | MF_CHECKED
        } else {
            MF_STRING
        };
        let month_flags = if cfg.metric == "month" {
            MF_STRING | MF_CHECKED
        } else {
            MF_STRING
        };
        append(
            today_flags,
            MENU_METRIC_TODAY,
            if is_ar { "الإجمالي: اليوم" } else { "Total: Today" },
        );
        append(
            session_flags,
            MENU_METRIC_SESSION,
            if is_ar { "الإجمالي: الجلسة" } else { "Total: Session" },
        );
        append(
            month_flags,
            MENU_METRIC_MONTH,
            if is_ar { "الإجمالي: الشهر" } else { "Total: Month" },
        );

        unsafe {
            let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
        }

        let show_total_flags = if cfg.show_total {
            MF_STRING | MF_CHECKED
        } else {
            MF_STRING
        };
        append(
            show_total_flags,
            MENU_TOGGLE_TOTAL,
            if is_ar {
                "إظهار عمود الإجمالي"
            } else {
                "Show Total Traffic"
            },
        );
        append(
            MF_STRING,
            MENU_RESET_POS,
            if is_ar {
                "إعادة ضبط الموضع"
            } else {
                "Reset Position"
            },
        );

        unsafe {
            let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
        }

        append(
            MF_STRING,
            MENU_HIDE_WIDGET,
            if is_ar {
                "إخفاء شريط السرعة"
            } else {
                "Hide Taskbar Widget"
            },
        );

        let mut pt = POINT::default();
        unsafe {
            let _ = GetCursorPos(&mut pt);
            let _ = SetForegroundWindow(hwnd);
        }

        {
            let Ok(mut state) = state_rc.try_borrow_mut() else {
                unsafe {
                    let _ = DestroyMenu(menu);
                }
                return;
            };
            if state.destroyed {
                unsafe {
                    let _ = DestroyMenu(menu);
                }
                return;
            }
            state.menu_open = true;
        }

        // TrackPopupMenu runs a nested modal message loop; hold zero RefCell borrows across it.
        let cmd = unsafe {
            TrackPopupMenu(
                menu,
                TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
                pt.x,
                pt.y,
                None,
                hwnd,
                None,
            )
            .0 as usize
        };

        let destroyed = match state_rc.try_borrow_mut() {
            Ok(mut state) => {
                state.menu_open = false;
                state.destroyed
            }
            Err(_) => true,
        };

        unsafe {
            let _ = PostMessageW(Some(hwnd), WM_NULL, WPARAM(0), LPARAM(0));
            let _ = DestroyMenu(menu);
        }

        if destroyed {
            return;
        }

        let mut next = cfg.clone();
        match cmd {
            MENU_OPEN_DASHBOARD => {
                let app_opt = lock_shared().app.clone();
                if let Some(app) = app_opt {
                    crate::show_main_dashboard(app);
                }
            }
            MENU_METRIC_TODAY => {
                next.metric = "today".to_string();
                emit_config_changed(next);
                reanchor_and_paint(hwnd, state_rc, true);
            }
            MENU_METRIC_SESSION => {
                next.metric = "session".to_string();
                emit_config_changed(next);
                reanchor_and_paint(hwnd, state_rc, true);
            }
            MENU_METRIC_MONTH => {
                next.metric = "month".to_string();
                emit_config_changed(next);
                reanchor_and_paint(hwnd, state_rc, true);
            }
            MENU_TOGGLE_TOTAL => {
                next.show_total = !next.show_total;
                emit_config_changed(next);
                reanchor_and_paint(hwnd, state_rc, true);
            }
            MENU_RESET_POS => {
                next.offset_x = 0;
                next.offset_y = 0;
                emit_config_changed(next);
                reanchor_and_paint(hwnd, state_rc, true);
            }
            MENU_HIDE_WIDGET => {
                next.enabled = false;
                emit_config_changed(next);
                reanchor_and_paint(hwnd, state_rc, false);
            }
            _ => {}
        }
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<WidgetWindowState>;
        if ptr.is_null() {
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        // Keep the Rc alive for the entire duration of this wnd_proc frame so nested
        // DestroyWindow / WM_NCDESTROY calls cannot free WidgetWindowState while on the stack.
        Rc::increment_strong_count(ptr);
        let state_rc = Rc::from_raw(ptr);

        if msg == WM_NCDESTROY {
            if let Ok(mut state) = state_rc.try_borrow_mut() {
                state.destroyed = true;
                state.teardown_tracking(hwnd);
            }
            WIDGET_HWND_RAW.store(0, Ordering::Release);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            // Consume the ownership ref stored in GWLP_USERDATA; `state_rc` drops on return.
            let _ = Rc::from_raw(ptr);
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }

        let taskbar_created_msg = match state_rc.try_borrow() {
            Ok(state) => {
                if state.destroyed {
                    return DefWindowProcW(hwnd, msg, wparam, lparam);
                }
                state.taskbar_created_msg
            }
            Err(_) => 0,
        };

        if msg == taskbar_created_msg && msg != 0 {
            let light = is_light_taskbar();
            if let Ok(mut state) = state_rc.try_borrow_mut() {
                state.light_taskbar = light;
                state.last_theme_check = Instant::now();
                state.unhook_shell_hooks();
            }
            reanchor_and_paint(hwnd, &state_rc, true);
            return LRESULT(0);
        }

        match msg {
            WM_TIMER if wparam.0 == TIMER_REANCHOR_ID => {
                let should_check_theme = state_rc
                    .try_borrow()
                    .map(|s| s.last_theme_check.elapsed() >= THEME_REFRESH_INTERVAL)
                    .unwrap_or(false);
                if should_check_theme {
                    let next_light = is_light_taskbar();
                    if let Ok(mut state) = state_rc.try_borrow_mut() {
                        state.last_theme_check = Instant::now();
                        if next_light != state.light_taskbar {
                            state.light_taskbar = next_light;
                            state.needs_paint = true;
                        }
                    }
                }
                reanchor_and_paint(hwnd, &state_rc, false);
                LRESULT(0)
            }
            WM_APP_SHELL_EVENT => {
                SHELL_EVENT_PENDING.store(false, Ordering::Release);
                reanchor_and_paint(hwnd, &state_rc, false);
                LRESULT(0)
            }
            WM_DISPLAYCHANGE | WM_DPICHANGED => {
                if let Ok(mut state) = state_rc.try_borrow_mut() {
                    state.last_dpi = 0;
                }
                reanchor_and_paint(hwnd, &state_rc, true);
                LRESULT(0)
            }
            0x0218 => {
                // WM_POWERBROADCAST: re-anchor and repaint cleanly after Sleep/Hibernate resume.
                const PBT_APMRESUMEAUTOMATIC: usize = 0x0012;
                const PBT_APMRESUMESUSPEND: usize = 0x0007;
                if wparam.0 == PBT_APMRESUMEAUTOMATIC || wparam.0 == PBT_APMRESUMESUSPEND {
                    reanchor_and_paint(hwnd, &state_rc, true);
                }
                LRESULT(1)
            }
            WM_SETTINGCHANGE => {
                let next_light = is_light_taskbar();
                let changed = if let Ok(mut state) = state_rc.try_borrow_mut() {
                    state.last_theme_check = Instant::now();
                    let c = next_light != state.light_taskbar;
                    state.light_taskbar = next_light;
                    c
                } else {
                    false
                };
                reanchor_and_paint(hwnd, &state_rc, changed);
                LRESULT(0)
            }
            WM_APP_CONFIG_UPDATED => {
                reanchor_and_paint(hwnd, &state_rc, true);
                LRESULT(0)
            }
            WM_APP_DATA_UPDATED => {
                let visible = if let Ok(mut state) = state_rc.try_borrow_mut() {
                    state.needs_paint = true;
                    state.visible
                } else {
                    false
                };
                if visible {
                    reanchor_and_paint(hwnd, &state_rc, true);
                }
                LRESULT(0)
            }
            WM_APP_SHUTDOWN => {
                if let Ok(mut state) = state_rc.try_borrow_mut() {
                    state.destroyed = true;
                    state.teardown_tracking(hwnd);
                }
                let _ = DestroyWindow(hwnd);
                LRESULT(0)
            }
            WM_SETCURSOR => {
                let cursor_name = state_rc
                    .try_borrow()
                    .map(|s| {
                        if s.dragging && s.drag_moved {
                            IDC_SIZEALL
                        } else {
                            IDC_HAND
                        }
                    })
                    .unwrap_or(IDC_HAND);
                if let Ok(cur) = LoadCursorW(None, cursor_name) {
                    let _ = SetCursor(Some(cur));
                    return LRESULT(1);
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_MOUSEMOVE => {
                let (tracking_leave, was_hovered, is_dragging) = match state_rc.try_borrow() {
                    Ok(state) => (state.tracking_leave, state.hovered, state.dragging),
                    Err(_) => return LRESULT(0),
                };
                if !tracking_leave {
                    let mut tme = TRACKMOUSEEVENT {
                        cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
                        dwFlags: TME_LEAVE,
                        hwndTrack: hwnd,
                        dwHoverTime: 0,
                    };
                    if TrackMouseEvent(&mut tme).is_ok() {
                        if let Ok(mut state) = state_rc.try_borrow_mut() {
                            state.tracking_leave = true;
                        }
                    }
                }
                if !was_hovered {
                    if let Ok(mut state) = state_rc.try_borrow_mut() {
                        state.hovered = true;
                    }
                    reanchor_and_paint(hwnd, &state_rc, true);
                }
                if is_dragging {
                    let mut pt = POINT::default();
                    if GetCursorPos(&mut pt).is_ok() {
                        let move_update = if let Ok(mut state) = state_rc.try_borrow_mut() {
                            if state.destroyed || !state.dragging {
                                None
                            } else {
                                let dx = pt.x - state.drag_start_cursor.x;
                                let dy = pt.y - state.drag_start_cursor.y;
                                let mut just_started = false;
                                if !state.drag_moved
                                    && (dx.abs() >= DRAG_THRESHOLD_PX
                                        || dy.abs() >= DRAG_THRESHOLD_PX)
                                {
                                    state.drag_moved = true;
                                    just_started = true;
                                }
                                if state.drag_moved {
                                    let new_ox =
                                        (state.drag_start_offset.0 + dx).clamp(-4000, 4000);
                                    let new_oy =
                                        (state.drag_start_offset.1 + dy).clamp(-4000, 4000);
                                    let step_x = new_ox - state.live_offset.0;
                                    let step_y = new_oy - state.live_offset.1;
                                    state.live_offset = (new_ox, new_oy);
                                    state.x = state.x.saturating_add(step_x);
                                    state.y = state.y.saturating_add(step_y);
                                    Some((just_started, state.x, state.y, state.width, state.height))
                                } else {
                                    None
                                }
                            }
                        } else {
                            None
                        };
                        if let Some((just_started, x, y, w, h)) = move_update {
                            if just_started {
                                if let Ok(cur) = LoadCursorW(None, IDC_SIZEALL) {
                                    let _ = SetCursor(Some(cur));
                                }
                            }
                            let _ = SetWindowPos(
                                hwnd,
                                Some(HWND_TOPMOST),
                                x,
                                y,
                                w,
                                h,
                                SWP_NOACTIVATE | SWP_SHOWWINDOW,
                            );
                        }
                    }
                }
                LRESULT(0)
            }
            WM_MOUSELEAVE_MSG => {
                let need_repaint = if let Ok(mut state) = state_rc.try_borrow_mut() {
                    state.tracking_leave = false;
                    if !state.dragging && state.hovered {
                        state.hovered = false;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if need_repaint {
                    reanchor_and_paint(hwnd, &state_rc, true);
                }
                LRESULT(0)
            }
            WM_LBUTTONDOWN => {
                let mut pt = POINT::default();
                let _ = GetCursorPos(&mut pt);
                let cfg = lock_shared().config.clone();
                if let Ok(mut state) = state_rc.try_borrow_mut() {
                    state.dragging = true;
                    state.drag_moved = false;
                    state.drag_start_cursor = pt;
                    state.drag_start_offset = (cfg.offset_x, cfg.offset_y);
                    state.live_offset = (cfg.offset_x, cfg.offset_y);
                }
                let _ = SetCapture(hwnd);
                LRESULT(0)
            }
            WM_LBUTTONUP => {
                let (was_dragging, did_move, (ox, oy)) =
                    if let Ok(mut state) = state_rc.try_borrow_mut() {
                        let info = (state.dragging, state.drag_moved, state.live_offset);
                        state.dragging = false;
                        state.drag_moved = false;
                        info
                    } else {
                        (false, false, (0, 0))
                    };
                if was_dragging {
                    // ReleaseCapture synchronously dispatches WM_CAPTURECHANGED; borrow is dropped.
                    let _ = ReleaseCapture();
                    let destroyed = state_rc.try_borrow().map(|s| s.destroyed).unwrap_or(true);
                    if !destroyed {
                        if did_move {
                            let mut next = lock_shared().config.clone();
                            next.offset_x = ox;
                            next.offset_y = oy;
                            emit_config_changed(next);
                            reanchor_and_paint(hwnd, &state_rc, true);
                        } else {
                            let app_opt = lock_shared().app.clone();
                            if let Some(app) = app_opt {
                                crate::show_main_dashboard(app);
                            }
                        }
                    }
                }
                LRESULT(0)
            }
            WM_CAPTURECHANGED => {
                let (was_dragging, did_move, (ox, oy)) =
                    if let Ok(mut state) = state_rc.try_borrow_mut() {
                        let info = (state.dragging, state.drag_moved, state.live_offset);
                        state.dragging = false;
                        state.drag_moved = false;
                        info
                    } else {
                        (false, false, (0, 0))
                    };
                if was_dragging {
                    if did_move {
                        let mut next = lock_shared().config.clone();
                        next.offset_x = ox;
                        next.offset_y = oy;
                        emit_config_changed(next);
                    }
                    reanchor_and_paint(hwnd, &state_rc, true);
                }
                LRESULT(0)
            }
            WM_LBUTTONDBLCLK => {
                let app_opt = lock_shared().app.clone();
                if let Some(app) = app_opt {
                    crate::show_main_dashboard(app.clone());
                    let _ = app.emit("netlock://open-analytics", ());
                }
                LRESULT(0)
            }
            WM_RBUTTONUP => {
                show_context_menu(hwnd, &state_rc);
                LRESULT(0)
            }
            WM_DESTROY => {
                if let Ok(mut state) = state_rc.try_borrow_mut() {
                    state.destroyed = true;
                    state.teardown_tracking(hwnd);
                }
                WIDGET_HWND_RAW.store(0, Ordering::Release);
                PostQuitMessage(0);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    pub fn spawn_worker(
        app: AppHandle,
        tray_state: TrayRuntimeState,
        initial: TaskbarWidgetConfig,
    ) {
        let clean = sanitize_config(initial);
        {
            let mut g = lock_shared();
            g.app = Some(app);
            g.tray_state = Some(tray_state);
            g.config = clean;
        }

        let cell = worker();
        let already_running = cell.lock().map(|g| g.is_some()).unwrap_or(false);
        if already_running {
            post_to_widget(WM_APP_CONFIG_UPDATED);
            return;
        }

        let (ready_tx, ready_rx) = mpsc::sync_channel::<isize>(1);
        let join = std::thread::Builder::new()
            .name("netlock-taskbar-widget".to_string())
            .spawn(move || unsafe {
                let hinstance = GetModuleHandleW(None).ok().map(|m| m.into());
                let class_name = w!("NetLockTaskbarTrafficWidget");
                let wc = WNDCLASSEXW {
                    cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                    style: CS_DBLCLKS,
                    lpfnWndProc: Some(wnd_proc),
                    hInstance: hinstance.unwrap_or_default(),
                    hCursor: LoadCursorW(None, IDC_HAND).unwrap_or_default(),
                    lpszClassName: class_name,
                    ..Default::default()
                };
                let _ = RegisterClassExW(&wc);

                let hwnd = match CreateWindowExW(
                    WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_TOPMOST | WS_EX_NOACTIVATE,
                    class_name,
                    w!("NetLock Traffic"),
                    WS_POPUP,
                    0,
                    0,
                    160,
                    40,
                    None,
                    None,
                    hinstance,
                    None,
                ) {
                    Ok(h) if !h.is_invalid() => h,
                    _ => {
                        let _ = ready_tx.send(0);
                        return;
                    }
                };

                let taskbar_created = RegisterWindowMessageW(w!("TaskbarCreated"));
                let state_rc = Rc::new(RefCell::new(WidgetWindowState::new(taskbar_created)));
                let state_raw = Rc::into_raw(Rc::clone(&state_rc));
                WIDGET_HWND_RAW.store(hwnd.0 as isize, Ordering::Release);
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_raw as isize);

                reanchor_and_paint(hwnd, &state_rc, true);
                drop(state_rc);
                let _ = ready_tx.send(hwnd.0 as isize);

                let mut msg = MSG::default();
                loop {
                    let ret = GetMessageW(&mut msg, None, 0, 0);
                    if ret.0 <= 0 {
                        break;
                    }
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            });

        if let Ok(join_handle) = join {
            if let Ok(hwnd_raw) = ready_rx.recv() {
                if hwnd_raw != 0 {
                    if let Ok(mut g) = cell.lock() {
                        *g = Some(WidgetHandle {
                            hwnd_raw,
                            join: Some(join_handle),
                        });
                    }
                } else {
                    let _ = join_handle.join();
                }
            }
        }
    }

    pub fn apply_config(config: TaskbarWidgetConfig) {
        let clean = sanitize_config(config);
        let (changed, enabled_changed, enabled, tray_opt) = {
            let mut g = lock_shared();
            let c = widget_layout_changed(&g.config, &clean);
            let ec = g.config.enabled != clean.enabled;
            let en = clean.enabled;
            g.config = clean;
            (c, ec, en, if ec { g.tray_state.clone() } else { None })
        };
        if enabled_changed {
            if let Some(tray) = tray_opt {
                tray.update_taskbar_widget_enabled(enabled);
            }
        }
        if changed {
            post_to_widget(WM_APP_CONFIG_UPDATED);
        }
    }

    pub fn update_from_settings(settings: &AppSettings) {
        let (changed, enabled_changed, enabled, tray_opt) = {
            let mut g = lock_shared();
            let next = sanitize_config(TaskbarWidgetConfig {
                enabled: settings.taskbar_widget_enabled,
                metric: settings.taskbar_widget_metric.clone(),
                show_total: settings.taskbar_widget_show_total,
                offset_x: settings.taskbar_widget_offset_x,
                offset_y: settings.taskbar_widget_offset_y,
                locale: settings.locale.clone(),
                theme: g.config.theme.clone(),
                speed_unit: settings.taskbar_widget_speed_unit.clone(),
                unit_mode: settings.taskbar_widget_unit_mode.clone(),
                fixed_width: settings.taskbar_widget_fixed_width,
                layout: settings.taskbar_widget_layout.clone(),
                show_cpu: settings.taskbar_widget_show_cpu,
                show_ram: settings.taskbar_widget_show_ram,
                show_sparkline: settings.taskbar_widget_show_sparkline,
                multi_monitor: settings.taskbar_widget_multi_monitor,
                floating_mode: settings.taskbar_widget_floating_mode,
                click_through: settings.taskbar_widget_click_through,
                auto_hide_offline: settings.taskbar_widget_auto_hide_offline,
            });
            let c = widget_layout_changed(&g.config, &next);
            let ec = g.config.enabled != next.enabled;
            let en = next.enabled;
            g.config = next;
            (c, ec, en, if ec { g.tray_state.clone() } else { None })
        };
        if enabled_changed {
            if let Some(tray) = tray_opt {
                tray.update_taskbar_widget_enabled(enabled);
            }
        }
        if changed {
            post_to_widget(WM_APP_CONFIG_UPDATED);
        }
    }

    #[allow(dead_code)]
    pub fn current_config() -> TaskbarWidgetConfig {
        lock_shared().config.clone()
    }

    pub fn toggle_enabled_and_emit() -> bool {
        let next = {
            let mut cfg = lock_shared().config.clone();
            cfg.enabled = !cfg.enabled;
            cfg
        };
        let new_enabled = next.enabled;
        emit_config_changed(next);
        post_to_widget(WM_APP_CONFIG_UPDATED);
        new_enabled
    }

    pub fn update_traffic(snap: &TrafficSnapshot) {
        let sess = pick_total_bytes(snap, "session");
        let today = pick_total_bytes(snap, "today");
        let month = pick_total_bytes(snap, "month");
        let online = snap.active_networks.iter().any(is_physical_online_adapter);

        let (data_changed, online_changed, enabled) = {
            let mut g = lock_shared();
            let oc = g.online != online;
            let c = oc
                || g.upload_bps != snap.total_upload_bps
                || g.download_bps != snap.total_download_bps
                || g.total_session_bytes != sess
                || g.total_today_bytes != today
                || g.total_month_bytes != month;
            g.online = online;
            g.upload_bps = snap.total_upload_bps;
            g.download_bps = snap.total_download_bps;
            g.total_session_bytes = sess;
            g.total_today_bytes = today;
            g.total_month_bytes = month;
            (c && g.config.enabled, oc, g.config.enabled)
        };

        if enabled && online_changed {
            post_to_widget(WM_APP_CONFIG_UPDATED);
        } else if data_changed {
            post_to_widget(WM_APP_DATA_UPDATED);
        }
    }

    pub fn shutdown() {
        let handle = match worker().lock() {
            Ok(mut g) => g.take(),
            Err(p) => p.into_inner().take(),
        };
        if let Some(mut h) = handle {
            if h.hwnd_raw != 0 {
                unsafe {
                    let _ = PostMessageW(
                        Some(HWND(h.hwnd_raw as *mut c_void)),
                        WM_APP_SHUTDOWN,
                        WPARAM(0),
                        LPARAM(0),
                    );
                }
            }
            if let Some(join) = h.join.take() {
                let _ = join.join();
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod win_widget {
    use super::*;
    pub fn spawn_worker(
        _app: AppHandle,
        _tray_state: TrayRuntimeState,
        _initial: TaskbarWidgetConfig,
    ) {
    }
    pub fn apply_config(_config: TaskbarWidgetConfig) {}
    pub fn update_from_settings(_settings: &AppSettings) {}
    pub fn current_config() -> TaskbarWidgetConfig {
        TaskbarWidgetConfig::default()
    }
    pub fn toggle_enabled_and_emit() -> bool {
        false
    }
    pub fn update_traffic(_snap: &TrafficSnapshot) {}
    pub fn shutdown() {}
}

#[allow(unused_imports)]
pub use win_widget::current_config;
pub use win_widget::{
    apply_config, shutdown, spawn_worker, toggle_enabled_and_emit, update_from_settings,
    update_traffic,
};

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    #[test]
    fn formats_speeds_and_totals_crisply() {
        assert_eq!(format_speed_rate(0), "0 B/s");
        assert_eq!(format_speed_rate(512), "512 B/s");
        assert_eq!(format_speed_rate(625), "625 B/s");
        assert_eq!(format_speed_rate(1024), "1.00 KB/s");
        assert_eq!(format_speed_rate(150 * 1024), "150.0 KB/s");
        assert_eq!(format_speed_rate(2 * 1024 * 1024), "2.00 MB/s");

        assert_eq!(format_total_bytes(0), "0 B");
        assert_eq!(format_total_bytes(320 * 1024 * 1024), "320.00 MB");
        assert_eq!(format_total_bytes(3 * 1024 * 1024 * 1024), "3.00 GB");
    }

    #[test]
    fn anchors_taskbar_on_ltr_rtl_top_and_vertical_edges() {
        let mon = RectI32 {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1080,
        };
        // Bottom LTR taskbar
        let shell_bottom = RectI32 {
            left: 0,
            top: 1032,
            right: 1920,
            bottom: 1080,
        };
        let tray_right = RectI32 {
            left: 1680,
            top: 1032,
            right: 1920,
            bottom: 1080,
        };
        let (x, y) = compute_taskbar_anchor(shell_bottom, Some(tray_right), mon, 180, 40, 6, 0, 0);
        assert_eq!((x, y), (1494, 1036));

        // Bottom RTL taskbar (tray on left)
        let tray_left = RectI32 {
            left: 0,
            top: 1032,
            right: 240,
            bottom: 1080,
        };
        let (x_rtl, y_rtl) =
            compute_taskbar_anchor(shell_bottom, Some(tray_left), mon, 180, 40, 6, 0, 0);
        assert_eq!((x_rtl, y_rtl), (246, 1036));

        // Top taskbar
        let shell_top = RectI32 {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 40,
        };
        let tray_top_right = RectI32 {
            left: 1700,
            top: 0,
            right: 1920,
            bottom: 40,
        };
        let (xt, yt) =
            compute_taskbar_anchor(shell_top, Some(tray_top_right), mon, 180, 34, 6, 0, 0);
        assert_eq!((xt, yt), (1514, 3));

        // Clamps extreme offsets inside monitor bounds
        let (xc, yc) =
            compute_taskbar_anchor(shell_bottom, Some(tray_right), mon, 180, 40, 6, 5000, 5000);
        assert_eq!((xc, yc), (1740, 1040));

        // Vertical taskbar (right edge)
        let shell_right = RectI32 {
            left: 1850,
            top: 0,
            right: 1920,
            bottom: 1080,
        };
        let tray_vert = RectI32 {
            left: 1850,
            top: 900,
            right: 1920,
            bottom: 1080,
        };
        let (xv, yv) = compute_taskbar_anchor(shell_right, Some(tray_vert), mon, 60, 40, 6, 0, 0);
        assert_eq!((xv, yv), (1855, 854));
    }

    #[test]
    fn picks_expected_total_metric_with_saturation() {
        let snap = TrafficSnapshot {
            timestamp: Utc::now(),
            total_download_bps: 100,
            total_upload_bps: 200,
            active_networks: Vec::new(),
            apps: Vec::new(),
            total_session_download_bytes: 10,
            total_session_upload_bytes: 20,
            total_today_download_bytes: 100,
            total_today_upload_bytes: 200,
            total_month_download_bytes: u64::MAX,
            total_month_upload_bytes: 5,
        };
        assert_eq!(pick_total_bytes(&snap, "session"), 30);
        assert_eq!(pick_total_bytes(&snap, "today"), 300);
        assert_eq!(pick_total_bytes(&snap, "month"), u64::MAX);
        assert_eq!(normalize_metric("weird"), "today");
        assert!(!TaskbarWidgetConfig::default().enabled);
    }

    #[test]
    fn detects_autohidden_and_revealed_taskbar_geometry() {
        // Exact Windows 11 Build 26300 monitor + auto-hide geometry observed live:
        let mon = RectI32 {
            left: 0,
            top: 0,
            right: 1536,
            bottom: 864,
        };
        let hidden_bottom = RectI32 {
            left: 0,
            top: 862,
            right: 1536,
            bottom: 910,
        };
        let animating_half = RectI32 {
            left: 0,
            top: 840,
            right: 1536,
            bottom: 888,
        };
        let revealed_bottom = RectI32 {
            left: 0,
            top: 816,
            right: 1536,
            bottom: 864,
        };
        assert!(!is_taskbar_revealed(hidden_bottom, mon));
        assert!(!is_taskbar_revealed(animating_half, mon));
        assert!(is_taskbar_revealed(revealed_bottom, mon));

        // Top, left, right auto-hidden vs revealed
        assert!(!is_taskbar_revealed(
            RectI32 {
                left: 0,
                top: -46,
                right: 1536,
                bottom: 2,
            },
            mon
        ));
        assert!(is_taskbar_revealed(
            RectI32 {
                left: 0,
                top: 0,
                right: 1536,
                bottom: 48,
            },
            mon
        ));
        assert!(!is_taskbar_revealed(
            RectI32 {
                left: 1534,
                top: 0,
                right: 1594,
                bottom: 864,
            },
            mon
        ));
        assert!(is_taskbar_revealed(
            RectI32 {
                left: 1476,
                top: 0,
                right: 1536,
                bottom: 864,
            },
            mon
        ));
    }

    #[test]
    fn fullscreen_hide_respects_taskbar_zorder() {
        // Maximized window behind the visible taskbar -> NEVER hide widget.
        assert!(!should_hide_for_fullscreen(false, false, true, false));
        assert!(!should_hide_for_fullscreen(true, false, true, false));
        // User brought taskbar up over a fullscreen D3D app/video -> SHOW widget.
        assert!(!should_hide_for_fullscreen(true, false, true, true));
        // Fullscreen borderless/D3D app genuinely covering taskbar -> HIDE widget.
        assert!(should_hide_for_fullscreen(false, true, true, false));
        assert!(should_hide_for_fullscreen(false, false, false, true));
    }

    #[test]
    fn widget_layout_changed_ignores_theme_and_normalizes_custom() {
        let a = sanitize_config(TaskbarWidgetConfig {
            theme: "custom".to_string(),
            ..TaskbarWidgetConfig::default()
        });
        assert_eq!(a.theme, "dark");
        let b = sanitize_config(TaskbarWidgetConfig {
            theme: "light".to_string(),
            ..TaskbarWidgetConfig::default()
        });
        assert_eq!(b.theme, "light");
        assert!(!widget_layout_changed(&a, &b));

        let c = sanitize_config(TaskbarWidgetConfig {
            metric: "month".to_string(),
            ..TaskbarWidgetConfig::default()
        });
        assert!(widget_layout_changed(&a, &c));
    }

    #[test]
    fn is_physical_online_adapter_excludes_virtual_and_apipa() {
        let base = |name: &str, ipv4: &str, kind: NetworkAdapterKind, is_connected: bool| {
            netlock_domain::ActiveNetworkInfo {
                adapter_guid: "{TEST}".into(),
                interface_name: name.into(),
                friendly_name: name.into(),
                ssid: None,
                kind,
                is_connected,
                is_vpn_or_warp: false,
                ipv4_addresses: vec![ipv4.into()],
                ipv6_addresses: vec![],
                assigned_profile_id: "default".into(),
                assigned_profile_name: "Default".into(),
                upload_bps: 0,
                download_bps: 0,
                upload_bytes_session: 0,
                download_bytes_session: 0,
            }
        };
        assert!(is_physical_online_adapter(&base(
            "Intel(R) Wi-Fi 6 AX201",
            "192.168.1.50",
            NetworkAdapterKind::Wifi,
            true
        )));
        assert!(!is_physical_online_adapter(&base(
            "VMware Virtual Ethernet Adapter for VMnet8",
            "192.168.120.1",
            NetworkAdapterKind::Ethernet,
            true
        )));
        assert!(!is_physical_online_adapter(&base(
            "vEthernet (WSL)",
            "172.24.16.1",
            NetworkAdapterKind::Ethernet,
            true
        )));
        assert!(!is_physical_online_adapter(&base(
            "Realtek PCIe GbE",
            "169.254.12.3",
            NetworkAdapterKind::Ethernet,
            true
        )));
        assert!(!is_physical_online_adapter(&base(
            "Intel(R) Wi-Fi 6 AX201",
            "192.168.1.50",
            NetworkAdapterKind::Wifi,
            false
        )));
    }
}
