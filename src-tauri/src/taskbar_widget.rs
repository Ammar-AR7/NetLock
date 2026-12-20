use netlock_domain::AppSettings;
use netlock_ipc::TrafficSnapshot;
use serde::{Deserialize, Serialize};
use tauri::AppHandle;

use crate::tray::TrayRuntimeState;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskbarWidgetConfig {
    pub enabled: bool,
    pub metric: String,
    pub show_total: bool,
    pub offset_x: i32,
    pub offset_y: i32,
    pub locale: String,
    pub theme: String,
}

impl Default for TaskbarWidgetConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            metric: "today".to_string(),
            show_total: true,
            offset_x: 0,
            offset_y: 0,
            locale: "ar".to_string(),
            theme: "dark".to_string(),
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

pub fn sanitize_config(mut cfg: TaskbarWidgetConfig) -> TaskbarWidgetConfig {
    cfg.metric = normalize_metric(&cfg.metric);
    cfg.locale = normalize_locale(&cfg.locale);
    cfg.offset_x = cfg.offset_x.clamp(-4000, 4000);
    cfg.offset_y = cfg.offset_y.clamp(-4000, 4000);
    cfg
}

pub fn format_speed_rate(bps: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;

    let v = bps as f64;
    if v < KB {
        format!("{bps} B/s")
    } else if v < 100.0 * KB {
        format!("{:.2} KB/s", v / KB)
    } else if v < MB {
        format!("{:.1} KB/s", v / KB)
    } else if v < 100.0 * MB {
        format!("{:.2} MB/s", v / MB)
    } else if v < GB {
        format!("{:.1} MB/s", v / MB)
    } else {
        format!("{:.2} GB/s", v / GB)
    }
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
    use std::ffi::c_void;
    use std::sync::{mpsc, Mutex, OnceLock};
    use std::thread::JoinHandle;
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
        GetForegroundWindow, GetMessageW, GetWindowLongPtrW, GetWindowRect, IsWindowVisible,
        KillTimer, LoadCursorW, PostMessageW, PostQuitMessage, RegisterClassExW,
        RegisterWindowMessageW, SetCursor, SetForegroundWindow, SetTimer, SetWindowLongPtrW,
        SetWindowPos, ShowWindow, TrackPopupMenu, TranslateMessage, UpdateLayeredWindow,
        CS_DBLCLKS, GWLP_USERDATA, HWND_TOPMOST, IDC_HAND, IDC_SIZEALL, MF_CHECKED, MF_SEPARATOR,
        MF_STRING, MSG, SWP_NOACTIVATE, SWP_SHOWWINDOW, SW_HIDE, TPM_NONOTIFY, TPM_RETURNCMD,
        TPM_RIGHTBUTTON, ULW_ALPHA, WM_APP, WM_CAPTURECHANGED, WM_DESTROY, WM_DISPLAYCHANGE,
        WM_DPICHANGED, WM_LBUTTONDBLCLK, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WM_NCDESTROY,
        WM_NULL, WM_RBUTTONUP, WM_SETCURSOR, WM_SETTINGCHANGE, WM_TIMER, WNDCLASSEXW,
        WS_EX_LAYERED, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP,
    };

    const AC_SRC_OVER_U8: u8 = 0;
    const AC_SRC_ALPHA_U8: u8 = 1;
    const WM_MOUSELEAVE_MSG: u32 = 0x02A3;
    const WM_APP_CONFIG_UPDATED: u32 = WM_APP + 101;
    const WM_APP_DATA_UPDATED: u32 = WM_APP + 102;
    const WM_APP_SHUTDOWN: u32 = WM_APP + 103;
    const TIMER_REANCHOR_ID: usize = 1;
    const TIMER_REANCHOR_MS: u32 = 2000;
    const DRAG_THRESHOLD_PX: i32 = 5;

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
        light_taskbar: bool,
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
                light_taskbar: is_light_taskbar(),
            }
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

    fn is_fullscreen_covering_monitor(widget_hwnd: HWND, shell_hwnd: HWND, mon: RectI32) -> bool {
        unsafe {
            if let Ok(state) = SHQueryUserNotificationState() {
                if state == QUNS_RUNNING_D3D_FULL_SCREEN || state == QUNS_PRESENTATION_MODE {
                    return true;
                }
            }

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

            let mut fg_rect = RECT::default();
            if GetWindowRect(fg, &mut fg_rect).is_ok() {
                return fg_rect.left <= mon.left
                    && fg_rect.top <= mon.top
                    && fg_rect.right >= mon.right
                    && fg_rect.bottom >= mon.bottom;
            }
        }
        false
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

        let min_h = (34.0 * scale).round() as i32;
        let max_h = (44.0 * scale).round() as i32;
        let win_h = (shell_thickness - (6.0 * scale).round() as i32).clamp(min_h, max_h);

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

    fn render_and_present(hwnd: HWND, state: &mut WidgetWindowState, layout: &LayoutMetrics) {
        let data = lock_shared().clone();
        let cfg = &data.config;
        let dpi = get_effective_dpi(hwnd);
        let scale = dpi as f32 / 96.0;
        let up_text = format_speed_rate(data.upload_bps);
        let down_text = format_speed_rate(data.download_bps);
        let total_raw = match cfg.metric.as_str() {
            "session" => data.total_session_bytes,
            "month" => data.total_month_bytes,
            _ => data.total_today_bytes,
        };
        let total_lbl = total_label(&cfg.metric, &cfg.locale);
        let total_val = format_total_bytes(total_raw);
        let rtl = cfg.locale == "ar";

        let (mut dst, mut txt) = match (state.dst_dib.take(), state.txt_dib.take()) {
            (Some(d), Some(t)) => (d, t),
            _ => return,
        };

        if !dst.ensure_size(layout.win_w, layout.win_h) || !txt.ensure_size(layout.win_w, layout.win_h) {
            state.dst_dib = Some(dst);
            state.txt_dib = Some(txt);
            return;
        }

        state.width = layout.win_w;
        state.height = layout.win_h;

        let (up_color, down_color, primary_color, label_color) = if state.light_taskbar {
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
            state.light_taskbar,
            state.hovered,
            state.dragging,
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

        // Column 1: upload / download arrows + rates (always crisp LTR reading for units).
        composite_text(
            &mut dst,
            &mut txt,
            state.font_arrow,
            "↑:",
            RECT {
                left: speed_x,
                top: top_y,
                right: speed_x + layout.arrow_w,
                bottom: bot_y,
            },
            false,
            false,
            up_color,
        );
        composite_text(
            &mut dst,
            &mut txt,
            state.font_speed,
            &up_text,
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
            state.font_arrow,
            "↓:",
            RECT {
                left: speed_x,
                top: bot_y,
                right: speed_x + layout.arrow_w,
                bottom: top_y + inner_h,
            },
            false,
            false,
            down_color,
        );
        composite_text(
            &mut dst,
            &mut txt,
            state.font_speed,
            &down_text,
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

        // Column 2: optional cumulative total readout.
        if cfg.show_total {
            composite_text(
                &mut dst,
                &mut txt,
                state.font_label,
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
                state.font_total,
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

        let pt_dst = POINT {
            x: state.x,
            y: state.y,
        };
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

        state.dst_dib = Some(dst);
        state.txt_dib = Some(txt);
    }

    fn reanchor_and_paint(hwnd: HWND, state: &mut WidgetWindowState, force_zorder: bool) {
        if state.dragging || state.menu_open {
            // While dragging/in-menu, only repaint in place without snapping back to anchor.
            let data = lock_shared().clone();
            let dpi = get_effective_dpi(hwnd);
            let up_text = format_speed_rate(data.upload_bps);
            let down_text = format_speed_rate(data.download_bps);
            let total_raw = match data.config.metric.as_str() {
                "session" => data.total_session_bytes,
                "month" => data.total_month_bytes,
                _ => data.total_today_bytes,
            };
            let layout = compute_layout(
                state,
                &data.config,
                state.height + ((6.0 * (dpi as f32 / 96.0)).round() as i32),
                dpi,
                &up_text,
                &down_text,
                total_label(&data.config.metric, &data.config.locale),
                &format_total_bytes(total_raw),
            );
            render_and_present(hwnd, state, &layout);
            return;
        }

        let data = lock_shared().clone();
        if !data.config.enabled {
            if state.visible {
                unsafe {
                    let _ = ShowWindow(hwnd, SW_HIDE);
                }
                state.visible = false;
            }
            return;
        }

        let shell_hwnd = match unsafe { FindWindowW(w!("Shell_TrayWnd"), None) } {
            Ok(h) if !h.is_invalid() => h,
            _ => {
                if state.visible {
                    unsafe {
                        let _ = ShowWindow(hwnd, SW_HIDE);
                    }
                    state.visible = false;
                }
                return;
            }
        };

        if unsafe { !IsWindowVisible(shell_hwnd).as_bool() } {
            if state.visible {
                unsafe {
                    let _ = ShowWindow(hwnd, SW_HIDE);
                }
                state.visible = false;
            }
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

        if is_fullscreen_covering_monitor(hwnd, shell_hwnd, mon_rect) {
            if state.visible {
                unsafe {
                    let _ = ShowWindow(hwnd, SW_HIDE);
                }
                state.visible = false;
            }
            return;
        }

        let tray_rect = unsafe { FindWindowExW(Some(shell_hwnd), None, w!("TrayNotifyWnd"), None) }
            .ok()
            .filter(|h| !h.is_invalid())
            .and_then(|tray_hwnd| {
                let mut r = RECT::default();
                unsafe { GetWindowRect(tray_hwnd, &mut r).ok().map(|()| rect_to_i32(r)) }
            });

        let dpi = get_effective_dpi(shell_hwnd);
        let scale = dpi as f32 / 96.0;
        let shell_thickness = shell_rect.width().min(shell_rect.height()).max(32);

        let up_text = format_speed_rate(data.upload_bps);
        let down_text = format_speed_rate(data.download_bps);
        let total_raw = match data.config.metric.as_str() {
            "session" => data.total_session_bytes,
            "month" => data.total_month_bytes,
            _ => data.total_today_bytes,
        };
        let layout = compute_layout(
            state,
            &data.config,
            shell_thickness,
            dpi,
            &up_text,
            &down_text,
            total_label(&data.config.metric, &data.config.locale),
            &format_total_bytes(total_raw),
        );

        let gap = (6.0 * scale).round() as i32;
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

        let moved_or_resized = x != state.x || y != state.y || layout.win_w != state.width || layout.win_h != state.height;
        state.x = x;
        state.y = y;

        render_and_present(hwnd, state, &layout);

        if force_zorder || !state.visible || moved_or_resized {
            unsafe {
                let _ = SetWindowPos(
                    hwnd,
                    Some(HWND_TOPMOST),
                    x,
                    y,
                    layout.win_w,
                    layout.win_h,
                    SWP_NOACTIVATE | SWP_SHOWWINDOW,
                );
            }
            state.visible = true;
        }
    }

    fn emit_config_changed(next_cfg: TaskbarWidgetConfig) {
        let clean = sanitize_config(next_cfg);
        let (app_opt, tray_opt) = {
            let mut g = lock_shared();
            g.config = clean.clone();
            (g.app.clone(), g.tray_state.clone())
        };
        if let (Some(app), Some(tray)) = (app_opt.as_ref(), tray_opt.as_ref()) {
            tray.update_taskbar_widget_enabled(clean.enabled);
            let _ = app.emit("netlock://taskbar-widget-changed", &clean);
        } else if let Some(app) = app_opt.as_ref() {
            let _ = app.emit("netlock://taskbar-widget-changed", &clean);
        }
    }

    fn show_context_menu(hwnd: HWND, state: &mut WidgetWindowState) {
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

        state.menu_open = true;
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
        state.menu_open = false;

        unsafe {
            let _ = PostMessageW(Some(hwnd), WM_NULL, WPARAM(0), LPARAM(0));
            let _ = DestroyMenu(menu);
        }

        let mut next = cfg.clone();
        match cmd {
            MENU_OPEN_DASHBOARD => {
                if let Some(app) = lock_shared().app.clone() {
                    crate::show_main_dashboard(app);
                }
            }
            MENU_METRIC_TODAY => {
                next.metric = "today".to_string();
                emit_config_changed(next);
                reanchor_and_paint(hwnd, state, true);
            }
            MENU_METRIC_SESSION => {
                next.metric = "session".to_string();
                emit_config_changed(next);
                reanchor_and_paint(hwnd, state, true);
            }
            MENU_METRIC_MONTH => {
                next.metric = "month".to_string();
                emit_config_changed(next);
                reanchor_and_paint(hwnd, state, true);
            }
            MENU_TOGGLE_TOTAL => {
                next.show_total = !next.show_total;
                emit_config_changed(next);
                reanchor_and_paint(hwnd, state, true);
            }
            MENU_RESET_POS => {
                next.offset_x = 0;
                next.offset_y = 0;
                emit_config_changed(next);
                reanchor_and_paint(hwnd, state, true);
            }
            MENU_HIDE_WIDGET => {
                next.enabled = false;
                emit_config_changed(next);
                reanchor_and_paint(hwnd, state, false);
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
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut WidgetWindowState;
        if ptr.is_null() {
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        let state = &mut *ptr;

        if msg == state.taskbar_created_msg && msg != 0 {
            state.light_taskbar = is_light_taskbar();
            reanchor_and_paint(hwnd, state, true);
            return LRESULT(0);
        }

        match msg {
            WM_TIMER if wparam.0 == TIMER_REANCHOR_ID => {
                let next_light = is_light_taskbar();
                if next_light != state.light_taskbar {
                    state.light_taskbar = next_light;
                }
                reanchor_and_paint(hwnd, state, true);
                LRESULT(0)
            }
            WM_DISPLAYCHANGE | WM_DPICHANGED => {
                state.last_dpi = 0;
                reanchor_and_paint(hwnd, state, true);
                LRESULT(0)
            }
            WM_SETTINGCHANGE => {
                state.light_taskbar = is_light_taskbar();
                reanchor_and_paint(hwnd, state, true);
                LRESULT(0)
            }
            WM_APP_CONFIG_UPDATED => {
                reanchor_and_paint(hwnd, state, true);
                LRESULT(0)
            }
            WM_APP_DATA_UPDATED => {
                if state.visible {
                    reanchor_and_paint(hwnd, state, false);
                }
                LRESULT(0)
            }
            WM_APP_SHUTDOWN => {
                let _ = KillTimer(Some(hwnd), TIMER_REANCHOR_ID);
                let _ = DestroyWindow(hwnd);
                LRESULT(0)
            }
            WM_SETCURSOR => {
                let cursor_name = if state.dragging && state.drag_moved {
                    IDC_SIZEALL
                } else {
                    IDC_HAND
                };
                if let Ok(cur) = LoadCursorW(None, cursor_name) {
                    let _ = SetCursor(Some(cur));
                    return LRESULT(1);
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_MOUSEMOVE => {
                if !state.tracking_leave {
                    let mut tme = TRACKMOUSEEVENT {
                        cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
                        dwFlags: TME_LEAVE,
                        hwndTrack: hwnd,
                        dwHoverTime: 0,
                    };
                    if TrackMouseEvent(&mut tme).is_ok() {
                        state.tracking_leave = true;
                    }
                }
                if !state.hovered {
                    state.hovered = true;
                    reanchor_and_paint(hwnd, state, false);
                }
                if state.dragging {
                    let mut pt = POINT::default();
                    if GetCursorPos(&mut pt).is_ok() {
                        let dx = pt.x - state.drag_start_cursor.x;
                        let dy = pt.y - state.drag_start_cursor.y;
                        if !state.drag_moved
                            && (dx.abs() >= DRAG_THRESHOLD_PX || dy.abs() >= DRAG_THRESHOLD_PX)
                        {
                            state.drag_moved = true;
                            if let Ok(cur) = LoadCursorW(None, IDC_SIZEALL) {
                                let _ = SetCursor(Some(cur));
                            }
                        }
                        if state.drag_moved {
                            let new_ox = (state.drag_start_offset.0 + dx).clamp(-4000, 4000);
                            let new_oy = (state.drag_start_offset.1 + dy).clamp(-4000, 4000);
                            let step_x = new_ox - state.live_offset.0;
                            let step_y = new_oy - state.live_offset.1;
                            state.live_offset = (new_ox, new_oy);
                            state.x = state.x.saturating_add(step_x);
                            state.y = state.y.saturating_add(step_y);
                            let _ = SetWindowPos(
                                hwnd,
                                Some(HWND_TOPMOST),
                                state.x,
                                state.y,
                                state.width,
                                state.height,
                                SWP_NOACTIVATE | SWP_SHOWWINDOW,
                            );
                        }
                    }
                }
                LRESULT(0)
            }
            WM_MOUSELEAVE_MSG => {
                state.tracking_leave = false;
                if !state.dragging && state.hovered {
                    state.hovered = false;
                    reanchor_and_paint(hwnd, state, false);
                }
                LRESULT(0)
            }
            WM_LBUTTONDOWN => {
                let mut pt = POINT::default();
                let _ = GetCursorPos(&mut pt);
                let cfg = lock_shared().config.clone();
                state.dragging = true;
                state.drag_moved = false;
                state.drag_start_cursor = pt;
                state.drag_start_offset = (cfg.offset_x, cfg.offset_y);
                state.live_offset = (cfg.offset_x, cfg.offset_y);
                let _ = SetCapture(hwnd);
                LRESULT(0)
            }
            WM_LBUTTONUP => {
                let was_dragging = state.dragging;
                let did_move = state.drag_moved;
                state.dragging = false;
                state.drag_moved = false;
                if was_dragging {
                    let _ = ReleaseCapture();
                    if did_move {
                        let mut next = lock_shared().config.clone();
                        next.offset_x = state.live_offset.0;
                        next.offset_y = state.live_offset.1;
                        emit_config_changed(next);
                        reanchor_and_paint(hwnd, state, true);
                    } else if let Some(app) = lock_shared().app.clone() {
                        crate::show_main_dashboard(app);
                    }
                }
                LRESULT(0)
            }
            WM_CAPTURECHANGED => {
                if state.dragging {
                    let did_move = state.drag_moved;
                    state.dragging = false;
                    state.drag_moved = false;
                    if did_move {
                        let mut next = lock_shared().config.clone();
                        next.offset_x = state.live_offset.0;
                        next.offset_y = state.live_offset.1;
                        emit_config_changed(next);
                    }
                    reanchor_and_paint(hwnd, state, true);
                }
                LRESULT(0)
            }
            WM_LBUTTONDBLCLK => {
                if let Some(app) = lock_shared().app.clone() {
                    crate::show_main_dashboard(app.clone());
                    let _ = app.emit("netlock://open-analytics", ());
                }
                LRESULT(0)
            }
            WM_RBUTTONUP => {
                show_context_menu(hwnd, state);
                LRESULT(0)
            }
            WM_DESTROY => {
                let _ = KillTimer(Some(hwnd), TIMER_REANCHOR_ID);
                PostQuitMessage(0);
                LRESULT(0)
            }
            WM_NCDESTROY => {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                let _ = Box::from_raw(ptr);
                DefWindowProcW(hwnd, msg, wparam, lparam)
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
                let state = Box::new(WidgetWindowState::new(taskbar_created));
                let state_ptr = Box::into_raw(state);
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);

                let _ = SetTimer(Some(hwnd), TIMER_REANCHOR_ID, TIMER_REANCHOR_MS, None);
                reanchor_and_paint(hwnd, &mut *state_ptr, true);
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
        let changed = {
            let mut g = lock_shared();
            if g.config == clean {
                false
            } else {
                g.config = clean;
                true
            }
        };
        if changed {
            post_to_widget(WM_APP_CONFIG_UPDATED);
        }
    }

    pub fn update_from_settings(settings: &AppSettings) {
        let (changed, enabled) = {
            let mut g = lock_shared();
            let next = sanitize_config(TaskbarWidgetConfig {
                enabled: settings.taskbar_widget_enabled,
                metric: settings.taskbar_widget_metric.clone(),
                show_total: settings.taskbar_widget_show_total,
                offset_x: settings.taskbar_widget_offset_x,
                offset_y: settings.taskbar_widget_offset_y,
                locale: settings.locale.clone(),
                theme: g.config.theme.clone(),
            });
            let c = g.config != next;
            g.config = next;
            (c, g.config.enabled)
        };
        let tray_opt = lock_shared().tray_state.clone();
        if let Some(tray) = tray_opt {
            tray.update_taskbar_widget_enabled(enabled);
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
        let sess = snap
            .total_session_download_bytes
            .saturating_add(snap.total_session_upload_bytes);
        let today = snap
            .total_today_download_bytes
            .saturating_add(snap.total_today_upload_bytes);
        let month = snap
            .total_month_download_bytes
            .saturating_add(snap.total_month_upload_bytes);

        let changed = {
            let mut g = lock_shared();
            let c = g.upload_bps != snap.total_upload_bps
                || g.download_bps != snap.total_download_bps
                || g.total_session_bytes != sess
                || g.total_today_bytes != today
                || g.total_month_bytes != month;
            g.upload_bps = snap.total_upload_bps;
            g.download_bps = snap.total_download_bps;
            g.total_session_bytes = sess;
            g.total_today_bytes = today;
            g.total_month_bytes = month;
            c && g.config.enabled
        };

        if changed {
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
    }
}
