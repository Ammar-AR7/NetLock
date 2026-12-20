use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use netlock_domain::{AppSettings, FirewallMode};
use netlock_ipc::{IpcRequest, IpcResponse};
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Wry};
use tauri_plugin_autostart::ManagerExt;

use crate::{ipc_client, shortcuts, taskbar_widget};

pub static IS_QUITTING: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Debug)]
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
    values: TrayMenuValues,
}

#[derive(Clone, Default)]
pub struct TrayRuntimeState {
    handles: Arc<Mutex<Option<TrayHandles>>>,
}

impl TrayRuntimeState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update_from_settings(&self, app: &AppHandle, settings: &AppSettings) {
        let mut guard = match self.handles.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if let Some(ref mut h) = *guard {
            h.values.locale = settings.locale.clone();
            h.values.firewall_mode = settings.firewall_mode;
            if settings.firewall_mode != FirewallMode::Paused {
                h.values.last_active_mode = settings.firewall_mode;
            }
            h.values.update_block_enabled = settings.windows_update_block_enabled;
            h.values.taskbar_widget_enabled = settings.taskbar_widget_enabled;
            h.values.autostart_enabled = app
                .autolaunch()
                .is_enabled()
                .unwrap_or(settings.autostart_enabled);
            apply_tray_labels(h);
        }
    }

    pub fn update_mode(&self, _app: &AppHandle, mode: FirewallMode) {
        let mut guard = match self.handles.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if let Some(ref mut h) = *guard {
            h.values.firewall_mode = mode;
            if mode != FirewallMode::Paused {
                h.values.last_active_mode = mode;
            }
            apply_tray_labels(h);
        }
    }

    pub fn update_update_block(&self, _app: &AppHandle, enabled: bool) {
        let mut guard = match self.handles.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if let Some(ref mut h) = *guard {
            h.values.update_block_enabled = enabled;
            apply_tray_labels(h);
        }
    }

    pub fn update_taskbar_widget_enabled(&self, enabled: bool) {
        let mut guard = match self.handles.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if let Some(ref mut h) = *guard {
            h.values.taskbar_widget_enabled = enabled;
            apply_tray_labels(h);
        }
    }

    pub fn update_locale_and_autostart(&self, app: &AppHandle, locale: &str) {
        let mut guard = match self.handles.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if let Some(ref mut h) = *guard {
            h.values.locale = locale.to_string();
            h.values.autostart_enabled = app.autolaunch().is_enabled().unwrap_or(false);
            apply_tray_labels(h);
        }
    }

    fn current_values(&self) -> TrayMenuValues {
        let guard = match self.handles.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        guard.as_ref().map(|h| h.values.clone()).unwrap_or_default()
    }

    pub fn current_mode_and_update_block(&self) -> (FirewallMode, bool) {
        let v = self.current_values();
        (v.firewall_mode, v.update_block_enabled)
    }

    pub fn current_last_active_mode(&self) -> FirewallMode {
        self.current_values().last_active_mode
    }
}

fn apply_tray_labels(h: &TrayHandles) {
    let is_ar = h.values.locale == "ar";
    let guard_on = h.values.firewall_mode == FirewallMode::WhitelistGuard;

    let open_label = if is_ar { "فتح لوحة التحكم" } else { "Open Dashboard" };
    let guard_label = match (is_ar, h.values.firewall_mode) {
        (true, FirewallMode::WhitelistGuard) => "الحظر الفوري مفعّل (اضغط للإيقاف المؤقت)",
        (true, FirewallMode::MonitorOnly) => "وضع المراقبة فقط (اضغط لتفعيل الحظر)",
        (true, FirewallMode::Paused) => "الحماية متوقفة مؤقتاً (اضغط لتفعيل الحظر)",
        (false, FirewallMode::WhitelistGuard) => "Whitelist Guard Active (Click to Pause)",
        (false, FirewallMode::MonitorOnly) => "Monitor Only (Click to Enable Guard)",
        (false, FirewallMode::Paused) => "Protection Paused (Click to Enable Guard)",
    };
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
    let _ = h.guard_item.set_text(guard_label);
    let _ = h.guard_item.set_checked(guard_on);
    let _ = h.update_item.set_text(update_label);
    let _ = h.update_item.set_checked(h.values.update_block_enabled);
    let _ = h
        .taskbar_widget_item
        .set_text(taskbar_label);
    let _ = h
        .taskbar_widget_item
        .set_checked(h.values.taskbar_widget_enabled);
    let _ = h.panic_item.set_text(panic_label);
    let _ = h.autostart_item.set_text(autostart_label);
    let _ = h.autostart_item.set_checked(h.values.autostart_enabled);
    let _ = h.quit_item.set_text(quit_label);
}

pub fn update_tooltip_status(app: &AppHandle, wfp_active: bool, filter_count: usize) {
    if let Some(tray) = app.tray_by_id("main_tray") {
        let text = if wfp_active {
            format!("NetLock — WFP Active ({filter_count} filters)")
        } else {
            "NetLock — Service Disconnected / Standby".to_string()
        };
        let _ = tray.set_tooltip(Some(text));
    }
}

pub fn setup_tray(app: &tauri::App, tray_state: TrayRuntimeState) -> tauri::Result<()> {
    let autostart_enabled = app.autolaunch().is_enabled().unwrap_or(false);

    let open_item = MenuItem::with_id(app, "open_dashboard", "فتح لوحة التحكم", true, None::<&str>)?;
    let guard_item = CheckMenuItem::with_id(
        app,
        "toggle_whitelist_guard",
        "الحظر الفوري مفعّل (Whitelist Guard)",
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
        true,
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
        autostart_enabled,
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

    {
        let mut guard = match tray_state.handles.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        *guard = Some(TrayHandles {
            open_item,
            guard_item,
            update_item,
            taskbar_widget_item,
            panic_item,
            autostart_item,
            quit_item,
            values: TrayMenuValues {
                autostart_enabled,
                ..TrayMenuValues::default()
            },
        });
    }

    let tray_state_menu = tray_state.clone();
    let mut builder = TrayIconBuilder::with_id("main_tray")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .tooltip("NetLock — Smart Windows Firewall & Traffic Guard")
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
                let enabled = taskbar_widget::toggle_enabled_and_emit();
                tray_state_menu.update_taskbar_widget_enabled(enabled);
            }
            "panic_reset" => {
                let app_handle = app.clone();
                let state_clone = tray_state_menu.clone();
                tauri::async_runtime::spawn(async move {
                    if ipc_client::send_rpc(IpcRequest::PanicReset, 20_000).await.is_ok() {
                        state_clone.update_mode(&app_handle, FirewallMode::WhitelistGuard);
                        state_clone.update_update_block(&app_handle, false);
                        let _ = app_handle.emit("netlock://tray-action", "panic_reset");
                    }
                });
            }
            "toggle_autostart" => {
                let launcher = app.autolaunch();
                let currently_enabled = launcher.is_enabled().unwrap_or(false);
                let res = if currently_enabled {
                    launcher.disable()
                } else {
                    launcher.enable()
                };
                if let Err(err) = res {
                    eprintln!("[NetLock tray] failed toggling Windows autostart: {err}");
                }
                let locale = tray_state_menu.current_values().locale;
                tray_state_menu.update_locale_and_autostart(app, &locale);
                let _ = app.emit("netlock://tray-action", "autostart");
            }
            "quit_app" => {
                IS_QUITTING.store(true, Ordering::SeqCst);
                taskbar_widget::shutdown();
                shortcuts::shutdown();
                let _ = app.remove_tray_by_id("main_tray");
                app.exit(0);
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
    Ok(())
}
