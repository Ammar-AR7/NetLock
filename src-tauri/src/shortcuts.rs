use std::sync::{mpsc, Mutex, OnceLock};
use netlock_domain::FirewallMode;
use netlock_ipc::{IpcRequest, IpcResponse};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager};

use crate::{ipc_client, tray::TrayRuntimeState};

pub const DEFAULT_TOGGLE_WINDOW_SHORTCUT: &str = "Ctrl+Alt+N";
pub const DEFAULT_TOGGLE_UNBLOCK_ALL_SHORTCUT: &str = "Ctrl+Alt+U";
pub const DEFAULT_TOGGLE_UPDATE_BLOCK_SHORTCUT: &str = "Ctrl+Alt+W";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalShortcutsConfig {
    pub enabled: bool,
    pub toggle_window: String,
    pub toggle_unblock_all: String,
    pub toggle_update_block: String,
}

impl Default for GlobalShortcutsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            toggle_window: DEFAULT_TOGGLE_WINDOW_SHORTCUT.to_string(),
            toggle_unblock_all: DEFAULT_TOGGLE_UNBLOCK_ALL_SHORTCUT.to_string(),
            toggle_update_block: DEFAULT_TOGGLE_UPDATE_BLOCK_SHORTCUT.to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ShortcutBindState {
    pub shortcut: String,
    pub active: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GlobalShortcutsStatus {
    pub enabled: bool,
    pub toggle_window: ShortcutBindState,
    pub toggle_unblock_all: ShortcutBindState,
    pub toggle_update_block: ShortcutBindState,
}

#[derive(Debug, Clone, Serialize)]
pub struct ShortcutActionEvent {
    pub action: String,
    pub value: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedHotkey {
    pub modifiers: u32,
    pub vk: u32,
}

const MOD_ALT_FLAG: u32 = 0x0001;
const MOD_CONTROL_FLAG: u32 = 0x0002;
const MOD_SHIFT_FLAG: u32 = 0x0004;
const MOD_WIN_FLAG: u32 = 0x0008;
const MOD_NOREPEAT_FLAG: u32 = 0x4000;

pub fn parse_shortcut_spec(raw: &str) -> Result<Option<ParsedHotkey>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    let mut modifiers: u32 = 0;
    let mut vk: Option<u32> = None;

    for token in trimmed.split('+').map(str::trim).filter(|s| !s.is_empty()) {
        match token.to_ascii_lowercase().as_str() {
            "ctrl" | "control" => modifiers |= MOD_CONTROL_FLAG,
            "alt" => modifiers |= MOD_ALT_FLAG,
            "shift" => modifiers |= MOD_SHIFT_FLAG,
            "win" | "super" | "meta" => modifiers |= MOD_WIN_FLAG,
            other => {
                if vk.is_some() {
                    return Err(format!("Shortcut '{trimmed}' cannot have multiple main keys"));
                }
                vk = Some(parse_virtual_key(other)?);
            }
        }
    }

    let key = vk.ok_or_else(|| format!("Shortcut '{trimmed}' is missing a main key"))?;
    let is_function_key = (0x70..=0x7B).contains(&key); // VK_F1..VK_F12
    if modifiers == 0 && !is_function_key {
        return Err("Include at least Ctrl, Alt, Shift, or Win (or use F1-F12)".into());
    }

    Ok(Some(ParsedHotkey {
        modifiers: modifiers | MOD_NOREPEAT_FLAG,
        vk: key,
    }))
}

fn parse_virtual_key(token: &str) -> Result<u32, String> {
    if token.len() == 1 {
        let ch = token.chars().next().unwrap().to_ascii_uppercase();
        if ch.is_ascii_alphanumeric() {
            return Ok(ch as u32);
        }
    }
    match token {
        "f1" => Ok(0x70),
        "f2" => Ok(0x71),
        "f3" => Ok(0x72),
        "f4" => Ok(0x73),
        "f5" => Ok(0x74),
        "f6" => Ok(0x75),
        "f7" => Ok(0x76),
        "f8" => Ok(0x77),
        "f9" => Ok(0x78),
        "f10" => Ok(0x79),
        "f11" => Ok(0x7A),
        "f12" => Ok(0x7B),
        "space" => Ok(0x20),
        "enter" | "return" => Ok(0x0D),
        "tab" => Ok(0x09),
        "insert" | "ins" => Ok(0x2D),
        "delete" | "del" => Ok(0x2E),
        "home" => Ok(0x24),
        "end" => Ok(0x23),
        "pageup" | "pgup" => Ok(0x21),
        "pagedown" | "pgdn" => Ok(0x22),
        "left" | "arrowleft" => Ok(0x25),
        "up" | "arrowup" => Ok(0x26),
        "right" | "arrowright" => Ok(0x27),
        "down" | "arrowdown" => Ok(0x28),
        "pause" => Ok(0x13),
        _ => Err(format!("Unsupported shortcut key '{token}'")),
    }
}

#[cfg(target_os = "windows")]
mod win_hotkeys {
    use super::*;
    use windows::Win32::Foundation::{LPARAM, WPARAM};
    use windows::Win32::System::Threading::GetCurrentThreadId;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        RegisterHotKey, UnregisterHotKey, HOT_KEY_MODIFIERS,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        GetMessageW, PeekMessageW, PostThreadMessageW, MSG, PM_NOREMOVE, WM_APP, WM_HOTKEY, WM_QUIT,
    };

    const ID_TOGGLE_WINDOW: i32 = 1;
    const ID_TOGGLE_UNBLOCK_ALL: i32 = 2;
    const ID_TOGGLE_UPDATE_BLOCK: i32 = 3;
    const WM_RELOAD_HOTKEYS: u32 = WM_APP + 42;

    enum WorkerCmd {
        Apply(GlobalShortcutsConfig, mpsc::SyncSender<GlobalShortcutsStatus>),
    }

    struct HotkeyWorkerHandle {
        thread_id: u32,
        cmd_tx: mpsc::Sender<WorkerCmd>,
        join: Option<std::thread::JoinHandle<()>>,
    }

    static WORKER: OnceLock<Mutex<Option<HotkeyWorkerHandle>>> = OnceLock::new();
    static LAST_STATUS: OnceLock<Mutex<GlobalShortcutsStatus>> = OnceLock::new();

    fn register_single(id: i32, raw: &str, enabled: bool) -> ShortcutBindState {
        let trimmed = raw.trim().to_string();
        if !enabled || trimmed.is_empty() {
            return ShortcutBindState {
                shortcut: trimmed,
                active: false,
                error: None,
            };
        }
        match parse_shortcut_spec(&trimmed) {
            Ok(Some(parsed)) => {
                let res = unsafe {
                    RegisterHotKey(None, id, HOT_KEY_MODIFIERS(parsed.modifiers), parsed.vk)
                };
                match res {
                    Ok(()) => ShortcutBindState {
                        shortcut: trimmed,
                        active: true,
                        error: None,
                    },
                    Err(err) => ShortcutBindState {
                        shortcut: trimmed,
                        active: false,
                        error: Some(format!("Shortcut conflict or unavailable: {err}")),
                    },
                }
            }
            Ok(None) => ShortcutBindState {
                shortcut: trimmed,
                active: false,
                error: None,
            },
            Err(msg) => ShortcutBindState {
                shortcut: trimmed,
                active: false,
                error: Some(msg),
            },
        }
    }

    fn apply_on_thread(cfg: &GlobalShortcutsConfig) -> GlobalShortcutsStatus {
        unsafe {
            let _ = UnregisterHotKey(None, ID_TOGGLE_WINDOW);
            let _ = UnregisterHotKey(None, ID_TOGGLE_UNBLOCK_ALL);
            let _ = UnregisterHotKey(None, ID_TOGGLE_UPDATE_BLOCK);
        }

        let status = GlobalShortcutsStatus {
            enabled: cfg.enabled,
            toggle_window: register_single(ID_TOGGLE_WINDOW, &cfg.toggle_window, cfg.enabled),
            toggle_unblock_all: register_single(
                ID_TOGGLE_UNBLOCK_ALL,
                &cfg.toggle_unblock_all,
                cfg.enabled,
            ),
            toggle_update_block: register_single(
                ID_TOGGLE_UPDATE_BLOCK,
                &cfg.toggle_update_block,
                cfg.enabled,
            ),
        };

        if let Some(lock) = LAST_STATUS.get() {
            if let Ok(mut g) = lock.lock() {
                *g = status.clone();
            }
        }
        status
    }

    fn handle_hotkey_pressed(app: &AppHandle, tray_state: &TrayRuntimeState, id: i32) {
        match id {
            ID_TOGGLE_WINDOW => {
                let app_h = app.clone();
                let _ = app.run_on_main_thread(move || {
                    let should_hide = app_h
                        .get_webview_window("main")
                        .map(|w| w.is_visible().unwrap_or(false) && w.is_focused().unwrap_or(false))
                        .unwrap_or(false);
                    if should_hide {
                        if let Some(w) = app_h.get_webview_window("main") {
                            let _ = w.hide();
                        }
                    } else {
                        crate::show_main_dashboard(app_h);
                    }
                });
            }
            ID_TOGGLE_UNBLOCK_ALL => {
                let (current_mode, _) = tray_state.current_mode_and_update_block();
                let next_mode = if current_mode == FirewallMode::Paused {
                    tray_state.current_last_active_mode()
                } else {
                    FirewallMode::Paused
                };
                let app_h = app.clone();
                let tray_c = tray_state.clone();
                tauri::async_runtime::spawn(async move {
                    if let Ok(IpcResponse::FirewallState(fw)) =
                        ipc_client::send_rpc(IpcRequest::SetFirewallMode { mode: next_mode }, 15_000)
                            .await
                    {
                        tray_c.update_mode(&app_h, fw.firewall_mode);
                        tray_c.update_update_block(&app_h, fw.windows_update_block_enabled);
                        let _ = app_h.emit("netlock://tray-action", "shortcut_firewall_mode");
                        let value = match fw.firewall_mode {
                            FirewallMode::WhitelistGuard => "whitelist_guard",
                            FirewallMode::MonitorOnly => "monitor_only",
                            FirewallMode::Paused => "paused",
                        };
                        let _ = app_h.emit(
                            "netlock://shortcut-triggered",
                            ShortcutActionEvent {
                                action: "toggle_unblock_all".into(),
                                value: value.into(),
                            },
                        );
                    }
                });
            }
            ID_TOGGLE_UPDATE_BLOCK => {
                let (current_mode, update_enabled) = tray_state.current_mode_and_update_block();
                let next_enabled = !update_enabled;
                let app_h = app.clone();
                let tray_c = tray_state.clone();
                tauri::async_runtime::spawn(async move {
                    if let Ok(IpcResponse::UpdateBlockResult(report)) = ipc_client::send_rpc(
                        IpcRequest::SetUpdateBlock {
                            enabled: next_enabled,
                        },
                        15_000,
                    )
                    .await
                    {
                        tray_c.update_update_block(&app_h, report.enabled);
                        if report.enabled && current_mode == FirewallMode::Paused {
                            tray_c.update_mode(&app_h, FirewallMode::WhitelistGuard);
                        }
                        let _ = app_h.emit("netlock://tray-action", "shortcut_update_block");
                        let _ = app_h.emit(
                            "netlock://shortcut-triggered",
                            ShortcutActionEvent {
                                action: "toggle_update_block".into(),
                                value: if report.enabled { "enabled" } else { "disabled" }.into(),
                            },
                        );
                    }
                });
            }
            _ => {}
        }
    }

    pub fn spawn_worker(app: AppHandle, tray_state: TrayRuntimeState, initial: GlobalShortcutsConfig) {
        let _ = LAST_STATUS.get_or_init(|| Mutex::new(GlobalShortcutsStatus::default()));
        let cell = WORKER.get_or_init(|| Mutex::new(None));
        if cell.lock().map(|g| g.is_some()).unwrap_or(false) {
            return;
        }

        let (cmd_tx, cmd_rx) = mpsc::channel::<WorkerCmd>();
        let (ready_tx, ready_rx) = mpsc::sync_channel::<u32>(1);

        let join_res = std::thread::Builder::new()
            .name("netlock-global-hotkeys".into())
            .spawn(move || unsafe {
                let mut msg = MSG::default();
                let _ = PeekMessageW(&mut msg, None, 0, 0, PM_NOREMOVE);
                let tid = GetCurrentThreadId();
                let _ = apply_on_thread(&initial);
                let _ = ready_tx.send(tid);

                loop {
                    let ret = GetMessageW(&mut msg, None, 0, 0);
                    if ret.0 <= 0 {
                        break;
                    }
                    if msg.message == WM_HOTKEY {
                        handle_hotkey_pressed(&app, &tray_state, msg.wParam.0 as i32);
                    } else if msg.message == WM_RELOAD_HOTKEYS {
                        while let Ok(WorkerCmd::Apply(next_cfg, reply)) = cmd_rx.try_recv() {
                            let status = apply_on_thread(&next_cfg);
                            let _ = reply.send(status);
                        }
                    }
                }

                let _ = UnregisterHotKey(None, ID_TOGGLE_WINDOW);
                let _ = UnregisterHotKey(None, ID_TOGGLE_UNBLOCK_ALL);
                let _ = UnregisterHotKey(None, ID_TOGGLE_UPDATE_BLOCK);
            });

        if let Ok(join_handle) = join_res {
            if let Ok(thread_id) = ready_rx.recv() {
                if let Ok(mut g) = cell.lock() {
                    *g = Some(HotkeyWorkerHandle {
                        thread_id,
                        cmd_tx,
                        join: Some(join_handle),
                    });
                }
            } else {
                let _ = join_handle.join();
            }
        }
    }

    pub fn apply(cfg: GlobalShortcutsConfig) -> Result<GlobalShortcutsStatus, String> {
        let Some(cell) = WORKER.get() else {
            return Err("Shortcut worker is not initialized".into());
        };
        let (cmd_tx, thread_id) = {
            let guard = cell.lock().map_err(|e| format!("Worker lock poisoned: {e}"))?;
            let Some(ref handle) = *guard else {
                return Err("Shortcut worker handle unavailable".into());
            };
            (handle.cmd_tx.clone(), handle.thread_id)
        };
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        cmd_tx
            .send(WorkerCmd::Apply(cfg, reply_tx))
            .map_err(|e| format!("Failed sending shortcut config: {e}"))?;
        unsafe {
            let _ = PostThreadMessageW(thread_id, WM_RELOAD_HOTKEYS, WPARAM(0), LPARAM(0));
        }
        reply_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .map_err(|_| "Timed out waiting for shortcut registration".into())
    }

    pub fn current_status() -> GlobalShortcutsStatus {
        LAST_STATUS
            .get()
            .and_then(|l| l.lock().ok().map(|g| g.clone()))
            .unwrap_or_default()
    }

    pub fn shutdown() {
        let handle = WORKER.get().and_then(|cell| match cell.lock() {
            Ok(mut guard) => guard.take(),
            Err(p) => p.into_inner().take(),
        });
        if let Some(mut h) = handle {
            unsafe {
                let _ = PostThreadMessageW(h.thread_id, WM_QUIT, WPARAM(0), LPARAM(0));
            }
            if let Some(join) = h.join.take() {
                let _ = join.join();
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod win_hotkeys {
    use super::*;
    pub fn spawn_worker(_app: AppHandle, _tray_state: TrayRuntimeState, _initial: GlobalShortcutsConfig) {}
    pub fn apply(cfg: GlobalShortcutsConfig) -> Result<GlobalShortcutsStatus, String> {
        Ok(GlobalShortcutsStatus {
            enabled: cfg.enabled,
            ..Default::default()
        })
    }
    pub fn current_status() -> GlobalShortcutsStatus {
        GlobalShortcutsStatus::default()
    }
    pub fn shutdown() {}
}

pub use win_hotkeys::{apply, current_status, shutdown, spawn_worker};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_and_function_shortcuts() {
        let n = parse_shortcut_spec("Ctrl+Alt+N").expect("valid").expect("some");
        assert_eq!(n.vk, 'N' as u32);
        assert_eq!(n.modifiers, MOD_CONTROL_FLAG | MOD_ALT_FLAG | MOD_NOREPEAT_FLAG);

        let f9 = parse_shortcut_spec("F9").expect("valid").expect("some");
        assert_eq!(f9.vk, 0x78);
        assert_eq!(f9.modifiers, MOD_NOREPEAT_FLAG);

        assert!(parse_shortcut_spec("").expect("empty ok").is_none());
        assert!(parse_shortcut_spec("N").is_err());
        assert!(parse_shortcut_spec("Ctrl+Alt").is_err());
        assert!(parse_shortcut_spec("Ctrl+Alt+N+M").is_err());
    }
}
