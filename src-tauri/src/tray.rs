use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use netlock_domain::{AppSettings, FirewallMode};
use netlock_ipc::{IpcRequest, IpcResponse};
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, Wry};
use tauri_plugin_autostart::ManagerExt;

use crate::{ipc_client, shortcuts, taskbar_widget};

pub static IS_QUITTING: AtomicBool = AtomicBool::new(false);

const INITIAL_TOOLTIP: &str = "NetLock — Smart Windows Firewall & Traffic Guard";

#[derive(Clone, Debug, PartialEq, Eq)]
struct TrayMenuValues {
    locale: String,
    firewall_mode: FirewallMode,
    last_active_mode: FirewallMode,
    update_block_enabled: bool,
    taskbar_widget_enabled: bool,
    autostart_enabled: bool,
}

impl Default for TrayMenuValues {
    fn default() -> Self {
        Self {
            locale: "ar".to_string(),
            firewall_mode: FirewallMode::WhitelistGuard,
            last_active_mode: FirewallMode::WhitelistGuard,
            update_block_enabled: false,
            taskbar_widget_enabled: false,
            autostart_enabled: false,
        }
    }
}

struct TrayHandles {
    open_item: MenuItem<Wry>,
    guard_item: CheckMenuItem<Wry>,
    update_item: CheckMenuItem<Wry>,
    taskbar_widget_item: CheckMenuItem<Wry>,
    panic_item: MenuItem<Wry>,
    autostart_item: CheckMenuItem<Wry>,
    quit_item: MenuItem<Wry>,
}

// MenuItem/CheckMenuItem handles are mutated strictly on the main event-loop thread,
// so no mutex is ever held across muda/Win32 calls (`set_text`, `set_checked`, `set_tooltip`).
thread_local! {
    static MAIN_TRAY_HANDLES: RefCell<Option<TrayHandles>> = RefCell::new(None);
}

pub fn clear_main_thread_handles() {
    MAIN_TRAY_HANDLES.with(|cell| {
        if let Ok(mut b) = cell.try_borrow_mut() {
            *b = None;
        }
    });
}

#[derive(Default)]
struct TrayValuesState {
    app: Option<AppHandle>,
    desired: TrayMenuValues,
    applied: Option<TrayMenuValues>,
    tooltip_desired: Option<String>,
    tooltip_applied: Option<String>,
}

impl TrayValuesState {
    fn is_dirty(&self) -> bool {
        self.applied.as_ref() != Some(&self.desired)
            || (self.tooltip_desired.is_some() && self.tooltip_desired != self.tooltip_applied)
    }
}

#[derive(Default)]
struct TrayRuntimeInner {
    values: Mutex<TrayValuesState>,
    update_queued: AtomicBool,
    autostart_refresh_in_flight: AtomicBool,
    autostart_gen: AtomicU64,
}

#[derive(Clone, Default)]
pub struct TrayRuntimeState {
    inner: Arc<TrayRuntimeInner>,
}

impl TrayRuntimeState {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock_values(&self) -> std::sync::MutexGuard<'_, TrayValuesState> {
        match self.inner.values.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }

    fn schedule_apply(&self, app_opt: Option<AppHandle>) {
        let Some(app) = app_opt else {
            return;
        };
        if self
            .inner
            .update_queued
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let state = self.clone();
        let app_for_closure = app.clone();
        if app
            .run_on_main_thread(move || {
                state.apply_pending_on_main_thread(&app_for_closure);
            })
            .is_err()
        {
            self.inner.update_queued.store(false, Ordering::Release);
        }
    }

    fn apply_pending_on_main_thread(&self, app: &AppHandle) {
        // Clear before taking the snapshot so concurrent updates either coalesce or re-queue.
        self.inner.update_queued.store(false, Ordering::Release);

        let (prev_applied, desired, prev_tooltip, desired_tooltip) = {
            let mut st = self.lock_values();
            if !st.is_dirty() {
                return;
            }
            let prev = st.applied.clone();
            let desired = st.desired.clone();
            let prev_tt = st.tooltip_applied.clone();
            let desired_tt = st.tooltip_desired.clone();
            st.applied = Some(desired.clone());
            if desired_tt.is_some() {
                st.tooltip_applied = desired_tt.clone();
            }
            (prev, desired, prev_tt, desired_tt)
        };

        MAIN_TRAY_HANDLES.with(|cell| {
            if let Ok(borrow) = cell.try_borrow() {
                if let Some(ref h) = *borrow {
                    apply_tray_labels_diff(h, prev_applied.as_ref(), &desired);
                }
            }
        });

        if let Some(tt) = desired_tooltip {
            if prev_tooltip.as_deref() != Some(tt.as_str()) {
                if let Some(tray) = app.tray_by_id("main_tray") {
                    let _ = tray.set_tooltip(Some(tt));
                }
            }
        }

        let (still_dirty, app_opt) = {
            let st = self.lock_values();
            let d = st.is_dirty();
            (d, if d { st.app.clone() } else { None })
        };
        if still_dirty {
            self.schedule_apply(app_opt);
        }
    }

    pub fn clear_app_handle(&self) {
        self.lock_values().app = None;
    }

    pub fn refresh_autostart_async(&self, app: &AppHandle) {
        if self
            .inner
            .autostart_refresh_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let expected_gen = self.inner.autostart_gen.load(Ordering::Acquire);
        let state = self.clone();
        let app_clone = app.clone();
        tauri::async_runtime::spawn_blocking(move || {
            let enabled = app_clone.autolaunch().is_enabled().unwrap_or(false);
            state
                .inner
                .autostart_refresh_in_flight
                .store(false, Ordering::Release);
            if state.inner.autostart_gen.load(Ordering::Acquire) == expected_gen {
                state.set_autostart_cached(&app_clone, enabled);
            }
        });
    }

    pub fn set_autostart_cached(&self, _app: &AppHandle, enabled: bool) {
        self.inner.autostart_gen.fetch_add(1, Ordering::AcqRel);
        let (dirty, app_opt) = {
            let mut st = self.lock_values();
            if st.desired.autostart_enabled == enabled {
                return;
            }
            st.desired.autostart_enabled = enabled;
            (st.is_dirty(), st.app.clone())
        };
        if dirty {
            self.schedule_apply(app_opt);
        }
    }

    pub fn update_locale_and_cached_autostart(
        &self,
        _app: &AppHandle,
        locale: &str,
        autostart_enabled: bool,
    ) {
        self.inner.autostart_gen.fetch_add(1, Ordering::AcqRel);
        let (dirty, app_opt) = {
            let mut st = self.lock_values();
            st.desired.locale = locale.to_string();
            st.desired.autostart_enabled = autostart_enabled;
            (st.is_dirty(), st.app.clone())
        };
        if dirty {
            self.schedule_apply(app_opt);
        }
    }

    pub fn update_from_settings(&self, _app: &AppHandle, settings: &AppSettings) {
        let (dirty, app_opt) = {
            let mut st = self.lock_values();
            st.desired.locale = settings.locale.clone();
            st.desired.firewall_mode = settings.firewall_mode;
            if settings.firewall_mode != FirewallMode::Paused {
                st.desired.last_active_mode = settings.firewall_mode;
            }
            st.desired.update_block_enabled = settings.windows_update_block_enabled;
            st.desired.taskbar_widget_enabled = settings.taskbar_widget_enabled;
            (st.is_dirty(), st.app.clone())
        };
        if dirty {
            self.schedule_apply(app_opt);
        }
    }

    pub fn update_mode(&self, _app: &AppHandle, mode: FirewallMode) {
        let (dirty, app_opt) = {
            let mut st = self.lock_values();
            st.desired.firewall_mode = mode;
            if mode != FirewallMode::Paused {
                st.desired.last_active_mode = mode;
            }
            (st.is_dirty(), st.app.clone())
        };
        if dirty {
            self.schedule_apply(app_opt);
        }
    }

    pub fn update_update_block(&self, _app: &AppHandle, enabled: bool) {
        let (dirty, app_opt) = {
            let mut st = self.lock_values();
            st.desired.update_block_enabled = enabled;
            (st.is_dirty(), st.app.clone())
        };
        if dirty {
            self.schedule_apply(app_opt);
        }
    }

    pub fn update_taskbar_widget_enabled(&self, enabled: bool) {
        let (dirty, app_opt) = {
            let mut st = self.lock_values();
            if st.desired.taskbar_widget_enabled == enabled {
                return;
            }
            st.desired.taskbar_widget_enabled = enabled;
            (st.is_dirty(), st.app.clone())
        };
        if dirty {
            self.schedule_apply(app_opt);
        }
    }

    pub fn update_locale_and_autostart(&self, app: &AppHandle, locale: &str) {
        let (dirty, app_opt) = {
            let mut st = self.lock_values();
            st.desired.locale = locale.to_string();
            (st.is_dirty(), st.app.clone())
        };
        if dirty {
            self.schedule_apply(app_opt);
        }
        self.refresh_autostart_async(app);
    }

    pub fn update_tooltip(&self, _app: &AppHandle, tooltip: String) {
        let (dirty, app_opt) = {
            let mut st = self.lock_values();
            if st.tooltip_desired.as_deref() == Some(tooltip.as_str()) {
                return;
            }
            st.tooltip_desired = Some(tooltip);
            (st.is_dirty(), st.app.clone())
        };
        if dirty {
            self.schedule_apply(app_opt);
        }
    }

    fn current_values(&self) -> TrayMenuValues {
        self.lock_values().desired.clone()
    }

    pub fn current_mode_and_update_block(&self) -> (FirewallMode, bool) {
        let v = self.current_values();
        (v.firewall_mode, v.update_block_enabled)
    }

    pub fn current_last_active_mode(&self) -> FirewallMode {
        self.current_values().last_active_mode
    }
}

fn guard_label_for(is_ar: bool, mode: FirewallMode) -> &'static str {
    match (is_ar, mode) {
        (true, FirewallMode::WhitelistGuard) => "الحظر الفوري مفعّل (اضغط للإيقاف المؤقت)",
        (true, FirewallMode::MonitorOnly) => "وضع المراقبة فقط (اضغط لتفعيل الحظر)",
        (true, FirewallMode::Paused) => "الحماية متوقفة مؤقتاً (اضغط لتفعيل الحظر)",
        (false, FirewallMode::WhitelistGuard) => "Whitelist Guard Active (Click to Pause)",
        (false, FirewallMode::MonitorOnly) => "Monitor Only (Click to Enable Guard)",
        (false, FirewallMode::Paused) => "Protection Paused (Click to Enable Guard)",
    }
}

fn apply_tray_labels_diff(h: &TrayHandles, prev: Option<&TrayMenuValues>, next: &TrayMenuValues) {
    let is_ar = next.locale == "ar";
    let guard_on = next.firewall_mode == FirewallMode::WhitelistGuard;

    let locale_changed = prev.map(|p| p.locale != next.locale).unwrap_or(true);
    let mode_changed = prev
        .map(|p| p.firewall_mode != next.firewall_mode)
        .unwrap_or(true);
    let update_changed = prev
        .map(|p| p.update_block_enabled != next.update_block_enabled)
        .unwrap_or(true);
    let widget_changed = prev
        .map(|p| p.taskbar_widget_enabled != next.taskbar_widget_enabled)
        .unwrap_or(true);
    let autostart_changed = prev
        .map(|p| p.autostart_enabled != next.autostart_enabled)
        .unwrap_or(true);

    if locale_changed {
        let open_label = if is_ar { "فتح لوحة التحكم" } else { "Open Dashboard" };
        let update_label = if is_ar {
            "حظر تحديثات ويندوز"
        } else {
            "Windows Update Block"
        };
        let taskbar_label = if is_ar {
            "شريط سرعة الشبكة في شريط المهام"
        } else {
            "Taskbar Speed Widget"
        };
        let panic_label = if is_ar {
            "استعادة الوضع الافتراضي (Panic Reset)"
        } else {
            "Panic Reset (Restore Default)"
        };
        let autostart_label = if is_ar {
            "التشغيل التلقائي مع ويندوز"
        } else {
            "Autostart with Windows"
        };
        let quit_label = if is_ar {
            "إغلاق الواجهة"
        } else {
            "Quit Dashboard"
        };

        let _ = h.open_item.set_text(open_label);
        let _ = h.update_item.set_text(update_label);
        let _ = h.taskbar_widget_item.set_text(taskbar_label);
        let _ = h.panic_item.set_text(panic_label);
        let _ = h.autostart_item.set_text(autostart_label);
        let _ = h.quit_item.set_text(quit_label);
    }

    if locale_changed || mode_changed {
        let _ = h
            .guard_item
            .set_text(guard_label_for(is_ar, next.firewall_mode));
    }
    if mode_changed {
        let _ = h.guard_item.set_checked(guard_on);
    }
    if update_changed {
        let _ = h.update_item.set_checked(next.update_block_enabled);
    }
    if widget_changed {
        let _ = h
            .taskbar_widget_item
            .set_checked(next.taskbar_widget_enabled);
    }
    if autostart_changed {
        let _ = h.autostart_item.set_checked(next.autostart_enabled);
    }
}

pub fn update_tooltip_status(app: &AppHandle, wfp_active: bool, filter_count: usize) {
    let text = if wfp_active {
        format!("NetLock — WFP Active ({filter_count} filters)")
    } else {
        "NetLock — Service Disconnected / Standby".to_string()
    };
    if let Some(tray_state) = app.try_state::<TrayRuntimeState>() {
        tray_state.update_tooltip(app, text);
    } else {
        let app_c = app.clone();
        let _ = app.run_on_main_thread(move || {
            if let Some(tray) = app_c.tray_by_id("main_tray") {
                let _ = tray.set_tooltip(Some(text));
            }
        });
    }
}

pub fn setup_tray(app: &tauri::App, tray_state: TrayRuntimeState) -> tauri::Result<()> {
    let initial_values = TrayMenuValues::default();

    let open_item = MenuItem::with_id(app, "open_dashboard", "فتح لوحة التحكم", true, None::<&str>)?;
    let guard_item = CheckMenuItem::with_id(
        app,
        "toggle_whitelist_guard",
        guard_label_for(true, initial_values.firewall_mode),
        true,
        true,
        None::<&str>,
    )?;
    let update_item = CheckMenuItem::with_id(
        app,
        "toggle_update_block",
        "حظر تحديثات ويندوز",
        true,
        false,
        None::<&str>,
    )?;
    let taskbar_widget_item = CheckMenuItem::with_id(
        app,
        "toggle_taskbar_widget",
        "شريط سرعة الشبكة في شريط المهام",
        true,
        false,
        None::<&str>,
    )?;
    let panic_item = MenuItem::with_id(
        app,
        "panic_reset",
        "استعادة الوضع الافتراضي (Panic Reset)",
        true,
        None::<&str>,
    )?;
    let autostart_item = CheckMenuItem::with_id(
        app,
        "toggle_autostart",
        "التشغيل التلقائي مع ويندوز",
        true,
        false,
        None::<&str>,
    )?;
    let quit_item = MenuItem::with_id(app, "quit_app", "إغلاق الواجهة", true, None::<&str>)?;

    let sep1 = PredefinedMenuItem::separator(app)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let sep3 = PredefinedMenuItem::separator(app)?;

    let menu = Menu::with_items(
        app,
        &[
            &open_item,
            &sep1,
            &guard_item,
            &update_item,
            &taskbar_widget_item,
            &panic_item,
            &sep2,
            &autostart_item,
            &sep3,
            &quit_item,
        ],
    )?;

    MAIN_TRAY_HANDLES.with(|cell| {
        if let Ok(mut b) = cell.try_borrow_mut() {
            *b = Some(TrayHandles {
                open_item,
                guard_item,
                update_item,
                taskbar_widget_item,
                panic_item,
                autostart_item,
                quit_item,
            });
        }
    });

    let (need_apply, app_opt) = {
        let mut st = tray_state.lock_values();
        st.app = Some(app.handle().clone());
        st.applied = Some(initial_values);
        st.tooltip_applied = Some(INITIAL_TOOLTIP.to_string());
        if st.tooltip_desired.is_none() {
            st.tooltip_desired = Some(INITIAL_TOOLTIP.to_string());
        }
        (st.is_dirty(), st.app.clone())
    };
    if need_apply {
        tray_state.schedule_apply(app_opt);
    }

    let tray_state_menu = tray_state.clone();
    let mut builder = TrayIconBuilder::with_id("main_tray")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .tooltip(INITIAL_TOOLTIP)
        .on_menu_event(move |app, event| match event.id.as_ref() {
            "open_dashboard" => {
                crate::show_main_dashboard(app.clone());
            }
            "toggle_whitelist_guard" => {
                let current = tray_state_menu.current_values();
                let next_mode = if current.firewall_mode == FirewallMode::WhitelistGuard {
                    FirewallMode::Paused
                } else {
                    FirewallMode::WhitelistGuard
                };
                let app_handle = app.clone();
                let state_clone = tray_state_menu.clone();
                tauri::async_runtime::spawn(async move {
                    if let Ok(IpcResponse::FirewallState(fw)) =
                        ipc_client::send_rpc(IpcRequest::SetFirewallMode { mode: next_mode }, 15_000)
                            .await
                    {
                        state_clone.update_mode(&app_handle, fw.firewall_mode);
                        state_clone
                            .update_update_block(&app_handle, fw.windows_update_block_enabled);
                        let _ = app_handle.emit("netlock://tray-action", "firewall_mode");
                    }
                });
            }
            "toggle_update_block" => {
                let current = tray_state_menu.current_values();
                let next_enabled = !current.update_block_enabled;
                let app_handle = app.clone();
                let state_clone = tray_state_menu.clone();
                tauri::async_runtime::spawn(async move {
                    if let Ok(IpcResponse::UpdateBlockResult(report)) = ipc_client::send_rpc(
                        IpcRequest::SetUpdateBlock {
                            enabled: next_enabled,
                        },
                        15_000,
                    )
                    .await
                    {
                        state_clone.update_update_block(&app_handle, report.enabled);
                        if report.enabled && current.firewall_mode == FirewallMode::Paused {
                            state_clone.update_mode(&app_handle, FirewallMode::WhitelistGuard);
                        }
                        let _ = app_handle.emit("netlock://tray-action", "update_block");
                    }
                });
            }
            "toggle_taskbar_widget" => {
                let _ = taskbar_widget::toggle_enabled_and_emit();
            }
            "panic_reset" => {
                let app_handle = app.clone();
                let state_clone = tray_state_menu.clone();
                tauri::async_runtime::spawn(async move {
                    if ipc_client::send_rpc(IpcRequest::PanicReset, 20_000)
                        .await
                        .is_ok()
                    {
                        state_clone.update_mode(&app_handle, FirewallMode::WhitelistGuard);
                        state_clone.update_update_block(&app_handle, false);
                        let _ = app_handle.emit("netlock://tray-action", "panic_reset");
                    }
                });
            }
            "toggle_autostart" => {
                let app_handle = app.clone();
                let state_clone = tray_state_menu.clone();
                tauri::async_runtime::spawn_blocking(move || {
                    let launcher = app_handle.autolaunch();
                    let currently_enabled = launcher.is_enabled().unwrap_or(false);
                    let target = !currently_enabled;
                    let res = if currently_enabled {
                        launcher.disable()
                    } else {
                        launcher.enable()
                    };
                    if let Err(err) = &res {
                        eprintln!("[NetLock tray] failed toggling Windows autostart: {err}");
                    }
                    let fallback = if res.is_ok() {
                        target
                    } else {
                        currently_enabled
                    };
                    let current = launcher.is_enabled().unwrap_or(fallback);
                    state_clone.set_autostart_cached(&app_handle, current);
                    let _ = app_handle.emit("netlock://tray-action", "autostart");
                });
            }
            "quit_app" => {
                IS_QUITTING.store(true, Ordering::SeqCst);
                let app_handle = app.clone();
                let state_clone = tray_state_menu.clone();
                // Hide visible UI windows immediately so quitting always feels instant.
                let app_hide = app.clone();
                let _ = app.run_on_main_thread(move || {
                    for label in ["main", "alert-popup", "splash"] {
                        if let Some(w) = app_hide.get_webview_window(label) {
                            let _ = w.hide();
                        }
                    }
                });
                // Watchdog ensures the desktop UI process never lingers as a zombie if a worker teardown stalls.
                std::thread::spawn(|| {
                    std::thread::sleep(std::time::Duration::from_millis(2500));
                    std::process::exit(0);
                });
                // Run shutdown joins and exit off the event-listener callback so
                // Tauri's global_event_listeners mutex is never held during teardown.
                tauri::async_runtime::spawn_blocking(move || {
                    taskbar_widget::shutdown();
                    shortcuts::shutdown();
                    state_clone.clear_app_handle();
                    let app_exit = app_handle.clone();
                    let _ = app_handle.run_on_main_thread(move || {
                        clear_main_thread_handles();
                        let _ = app_exit.remove_tray_by_id("main_tray");
                        app_exit.exit(0);
                    });
                });
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                crate::show_main_dashboard(tray.app_handle().clone());
            }
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }

    builder.build(app)?;
    tray_state.refresh_autostart_async(app.handle());
    Ok(())
}
