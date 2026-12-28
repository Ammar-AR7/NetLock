#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod alerts;
mod ipc_client;
mod service_manager;
mod shortcuts;
mod single_instance;
mod taskbar_widget;
mod tray;
mod updater;

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use netlock_domain::{AppSettings, AskToConnectDecision, FirewallMode, QuotaAction, QuotaDecision, QuotaPeriod};
use netlock_ipc::{AskToConnectPrompt, IpcRequest, IpcResponse, QuotaAlertPayload};
use serde::Serialize;
use tauri::{AppHandle, Manager, State};
use tauri_plugin_autostart::{MacosLauncher, ManagerExt};

use alerts::{PendingAlertsSnapshot, PendingAlertsState};
use ipc_client::{ConnectionSnapshot, PipeConnectionState};
use service_manager::{HostServiceDiagnostics, ServiceAction};
use shortcuts::{GlobalShortcutsConfig, GlobalShortcutsStatus};
use taskbar_widget::TaskbarWidgetConfig;
use tray::{TrayRuntimeState, IS_QUITTING};
use updater::UpdateCheckResult;

#[derive(Debug, Serialize)]
pub struct HostStatusResponse {
    pub connection: ConnectionSnapshot,
    pub diagnostics: HostServiceDiagnostics,
    pub autostart_enabled: bool,
}

#[tauri::command]
async fn ipc_request(
    app: AppHandle,
    tray_state: State<'_, TrayRuntimeState>,
    conn_state: State<'_, PipeConnectionState>,
    request: IpcRequest,
) -> Result<IpcResponse, String> {
    let timeout_ms = match request {
        IpcRequest::ScanApps { .. } | IpcRequest::PanicReset => 20_000,
        IpcRequest::SetFirewallMode { .. }
        | IpcRequest::SetUpdateBlock { .. }
        | IpcRequest::SetWarpDnsGuard { .. }
        | IpcRequest::UpsertNetworkProfile { .. }
        | IpcRequest::RespondQuotaAlert { .. } => 15_000,
        _ => 6_000,
    };

    match ipc_client::send_rpc(request.clone(), timeout_ms).await {
        Ok(resp) => {
            conn_state.set_status(&app, true, "connected", None);
            match &resp {
                IpcResponse::Snapshot(snap) => {
                    tray_state.update_from_settings(&app, &snap.settings);
                    taskbar_widget::update_from_settings(&snap.settings);
                }
                IpcResponse::Settings(settings) => {
                    tray_state.update_from_settings(&app, settings);
                    taskbar_widget::update_from_settings(settings);
                }
                IpcResponse::FirewallState(fw) => {
                    tray_state.update_mode(&app, fw.firewall_mode);
                    tray_state.update_update_block(&app, fw.windows_update_block_enabled);
                }
                IpcResponse::UpdateBlockResult(report) => {
                    tray_state.update_update_block(&app, report.enabled);
                }
                IpcResponse::PanicResetResult(report) => {
                    tray_state.update_mode(&app, report.firewall_mode);
                    tray_state.update_update_block(&app, report.windows_update_restored.enabled);
                }
                _ => {}
            }
            Ok(resp)
        }
        Err(err) => {
            match &err {
                ipc_client::PipeError::ServiceUnavailable(msg) => {
                    conn_state.set_status(&app, false, "disconnected", Some(msg.clone()));
                }
                ipc_client::PipeError::AccessDenied(msg) => {
                    conn_state.set_status(&app, false, "access_denied", Some(msg.clone()));
                }
                ipc_client::PipeError::Timeout(_) => {
                    conn_state.set_status(&app, false, "timeout", Some(err.to_string()));
                }
                ipc_client::PipeError::Codec(_) | ipc_client::PipeError::UnexpectedResponse => {
                    conn_state.set_status(&app, false, "protocol_error", Some(err.to_string()));
                }
                ipc_client::PipeError::Io(_) => {
                    conn_state.set_status(&app, false, "disconnected", Some(err.to_string()));
                }
                ipc_client::PipeError::Remote { .. } => {
                    conn_state.set_status(&app, true, "connected", Some(err.to_string()));
                }
            }
            Err(err.to_string())
        }
    }
}

#[tauri::command]
async fn get_host_status(
    app: AppHandle,
    conn_state: State<'_, PipeConnectionState>,
) -> Result<HostStatusResponse, String> {
    let connection = conn_state.snapshot();
    let app_clone = app.clone();
    // Run Windows SCM / Registry autostart checks off the UI command thread.
    let (diagnostics, autostart_enabled) = tauri::async_runtime::spawn_blocking(move || {
        let autostart_enabled = app_clone.autolaunch().is_enabled().unwrap_or(false);
        let res_dir = app_clone.path().resource_dir().ok();
        let diagnostics = service_manager::collect_diagnostics(res_dir.as_deref());
        (diagnostics, autostart_enabled)
    })
    .await
    .map_err(|e| e.to_string())?;

    Ok(HostStatusResponse {
        connection,
        diagnostics,
        autostart_enabled,
    })
}

#[tauri::command]
async fn trigger_service_action(
    app: AppHandle,
    tray_state: State<'_, TrayRuntimeState>,
    action: ServiceAction,
) -> Result<String, String> {
    let is_full_uninstall = matches!(action, ServiceAction::FullUninstallApp);
    let app_worker = app.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        if is_full_uninstall {
            let _ = app_worker.autolaunch().disable();
        }
        let res_dir = app_worker.path().resource_dir().ok();
        service_manager::execute_service_action(action, res_dir.as_deref())
    })
    .await
    .map_err(|e| e.to_string())??;

    if is_full_uninstall && result.contains("uninstall.exe") {
        IS_QUITTING.store(true, Ordering::SeqCst);
        let app_quit = app.clone();
        let tray_quit = tray_state.inner().clone();
        tauri::async_runtime::spawn_blocking(move || {
            taskbar_widget::shutdown();
            shortcuts::shutdown();
            tray_quit.clear_app_handle();
            std::thread::sleep(Duration::from_millis(350));
            let app_exit = app_quit.clone();
            let _ = app_quit.run_on_main_thread(move || {
                tray::clear_main_thread_handles();
                let _ = app_exit.remove_tray_by_id("main_tray");
                app_exit.exit(0);
            });
        });
    }
    Ok(result)
}

#[tauri::command]
async fn sync_ui_tray_preferences(
    app: AppHandle,
    tray_state: State<'_, TrayRuntimeState>,
    locale: String,
    firewall_mode: Option<FirewallMode>,
    windows_update_block_enabled: Option<bool>,
) -> Result<(), String> {
    let tray = tray_state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        if let Some(mode) = firewall_mode {
            tray.update_mode(&app, mode);
        }
        if let Some(wb) = windows_update_block_enabled {
            tray.update_update_block(&app, wb);
        }
        tray.update_locale_and_autostart(&app, &locale);
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn set_windows_autostart(
    app: AppHandle,
    tray_state: State<'_, TrayRuntimeState>,
    enabled: bool,
    locale: Option<String>,
) -> Result<bool, String> {
    let tray = tray_state.inner().clone();
    let app_clone = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let launcher = app_clone.autolaunch();
        if enabled {
            launcher.enable().map_err(|e| e.to_string())?;
        } else {
            launcher.disable().map_err(|e| e.to_string())?;
        }
        let current = launcher.is_enabled().unwrap_or(enabled);
        tray.update_locale_and_cached_autostart(
            &app_clone,
            locale.as_deref().unwrap_or("ar"),
            current,
        );
        Ok(current)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn get_pending_alerts(alerts_state: State<'_, PendingAlertsState>) -> PendingAlertsSnapshot {
    alerts_state.snapshot()
}

#[tauri::command]
async fn resolve_ask_to_connect(
    app: AppHandle,
    alerts_state: State<'_, PendingAlertsState>,
    prompt_id: String,
    decision: AskToConnectDecision,
) -> Result<(), String> {
    if !prompt_id.starts_with("preview-") {
        ipc_client::send_rpc(
            IpcRequest::RespondAskToConnect {
                prompt_id: prompt_id.clone(),
                decision,
            },
            5_000,
        )
        .await
        .map_err(|e| e.to_string())?;
    }
    let _ = alerts_state.remove_ask(&prompt_id);
    let state_c = alerts_state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let fresh = state_c.snapshot();
        alerts::sync_alert_popup_window(&app, &state_c, &fresh, false)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn resolve_quota_alert(
    app: AppHandle,
    alerts_state: State<'_, PendingAlertsState>,
    alert_id: String,
    profile_id: String,
    decision: QuotaDecision,
) -> Result<(), String> {
    if !alert_id.starts_with("preview-") {
        ipc_client::send_rpc(
            IpcRequest::RespondQuotaAlert {
                alert_id: alert_id.clone(),
                profile_id,
                decision,
            },
            5_000,
        )
        .await
        .map_err(|e| e.to_string())?;
    }
    let _ = alerts_state.remove_quota(&alert_id);
    let state_c = alerts_state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let fresh = state_c.snapshot();
        alerts::sync_alert_popup_window(&app, &state_c, &fresh, false)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn dismiss_alert_popup(
    app: AppHandle,
    alerts_state: State<'_, PendingAlertsState>,
) -> Result<(), String> {
    let existing = alerts_state.snapshot();
    let prompt_ids: Vec<String> = existing
        .ask_prompts
        .into_iter()
        .map(|p| p.prompt_id)
        .filter(|id| !id.starts_with("preview-"))
        .collect();
    if !prompt_ids.is_empty() {
        tauri::async_runtime::spawn(async move {
            for prompt_id in prompt_ids {
                let _ = ipc_client::send_rpc(
                    IpcRequest::DismissAskToConnect { prompt_id },
                    5_000,
                )
                .await;
            }
        });
    }
    let _ = alerts_state.clear_all();
    let state_c = alerts_state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let fresh = state_c.snapshot();
        alerts::sync_alert_popup_window(&app, &state_c, &fresh, false)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn preview_alert_popup(
    app: AppHandle,
    alerts_state: State<'_, PendingAlertsState>,
    kind: String,
) -> Result<(), String> {
    let state_c = alerts_state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let now = chrono::Utc::now();
        if kind == "quota" {
            alerts::push_quota_alert_with_focus(
                &app,
                &state_c,
                QuotaAlertPayload {
                    alert_id: format!("preview-quota-{}", now.timestamp_millis()),
                    timestamp: now,
                    profile_id: "__default_unknown__".into(),
                    profile_name: "Home Wi-Fi 5G".into(),
                    period: QuotaPeriod::Daily,
                    action: QuotaAction::AskCutContinue,
                    bytes_used: 4_850_000_000,
                    quota_limit_bytes: 5_000_000_000,
                },
                true,
            )
        } else {
            alerts::push_ask_to_connect_with_focus(
                &app,
                &state_c,
                AskToConnectPrompt {
                    prompt_id: format!("preview-ask-{}", now.timestamp_millis()),
                    timestamp: now,
                    app_id: "app_preview".into(),
                    family_id: "fam_preview".into(),
                    app_name: "curl.exe".into(),
                    exe_path: r"C:\Windows\System32\curl.exe".into(),
                    publisher: Some("Microsoft Windows".into()),
                    icon_base64: None,
                    remote_addr: "104.16.132.229".into(),
                    remote_port: 443,
                    protocol: "TCP".into(),
                    network_profile_id: "__default_unknown__".into(),
                    network_name: "Wi-Fi (5G)".into(),
                    family_member_count: 3,
                    install_dir: Some(r"C:\Windows\System32".into()),
                    reason: "outbound_attempt".into(),
                    is_new_install: false,
                    network_capable: true,
                },
                true,
            )
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

static SPLASH_FINISHED: AtomicBool = AtomicBool::new(false);
static LAUNCHED_MINIMIZED: AtomicBool = AtomicBool::new(false);

pub fn reveal_main_and_close_splash(app: &AppHandle) {
    if SPLASH_FINISHED.swap(true, Ordering::SeqCst) {
        return;
    }
    let app_clone = app.clone();
    let _ = app.run_on_main_thread(move || {
        if let Some(splash) = app_clone.get_webview_window("splash") {
            let _ = splash.close();
        }
        if !LAUNCHED_MINIMIZED.load(Ordering::SeqCst) {
            if let Some(main_window) = app_clone.get_webview_window("main") {
                let _ = main_window.show();
                let _ = main_window.unminimize();
                let _ = main_window.set_focus();
            }
        }
    });
}

#[tauri::command]
fn finish_splash(app: AppHandle) {
    reveal_main_and_close_splash(&app);
}

#[tauri::command]
fn show_main_dashboard(app: AppHandle) {
    LAUNCHED_MINIMIZED.store(false, Ordering::SeqCst);
    let should_close_splash = !SPLASH_FINISHED.swap(true, Ordering::SeqCst);
    let app_clone = app.clone();
    let _ = app.run_on_main_thread(move || {
        if should_close_splash {
            if let Some(splash) = app_clone.get_webview_window("splash") {
                let _ = splash.close();
            }
        }
        if let Some(window) = app_clone.get_webview_window("main") {
            let _ = window.show();
            let _ = window.unminimize();
            let _ = window.set_focus();
        }
    });
}

#[tauri::command]
async fn check_for_app_update() -> Result<UpdateCheckResult, String> {
    tauri::async_runtime::spawn_blocking(updater::check_latest_release_sync)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn download_and_install_update(
    app: AppHandle,
    tray_state: State<'_, TrayRuntimeState>,
    download_url: String,
    version: String,
    expected_sha256: Option<String>,
    asset_size_bytes: Option<u64>,
) -> Result<String, String> {
    let app_worker = app.clone();
    let dest = tauri::async_runtime::spawn_blocking(move || {
        updater::download_and_launch_update_sync(
            &app_worker,
            &download_url,
            &version,
            expected_sha256.as_deref(),
            asset_size_bytes.unwrap_or(0),
        )
    })
    .await
    .map_err(|e| e.to_string())??;

    // Installer was launched elevated via ShellExecuteW("/P /UPDATE /R"); exit cleanly so files unlock cleanly.
    IS_QUITTING.store(true, Ordering::SeqCst);
    let app_quit = app.clone();
    let tray_quit = tray_state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        taskbar_widget::shutdown();
        shortcuts::shutdown();
        tray_quit.clear_app_handle();
        std::thread::sleep(Duration::from_millis(300));
        let app_exit = app_quit.clone();
        let _ = app_quit.run_on_main_thread(move || {
            tray::clear_main_thread_handles();
            let _ = app_exit.remove_tray_by_id("main_tray");
            app_exit.exit(0);
        });
    });

    Ok(dest.to_string_lossy().to_string())
}

#[tauri::command]
fn get_app_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

fn normalize_explorer_path(raw: &str) -> Result<(String, bool), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('"')
        || trimmed.chars().any(|c| c.is_control())
    {
        return Err("Invalid path.".to_string());
    }
    let path = std::path::Path::new(trimmed);
    if !path.is_absolute() {
        return Err("Path must be absolute.".to_string());
    }
    let meta = std::fs::metadata(path).map_err(|_| "Path does not exist.".to_string())?;
    let is_file = meta.is_file();
    if !is_file && !meta.is_dir() {
        return Err("Path must refer to an existing file or folder.".to_string());
    }
    let canonical = std::fs::canonicalize(path).map_err(|_| "Failed to resolve path.".to_string())?;
    let raw_str = canonical.to_string_lossy();
    let clean = if let Some(unc) = raw_str.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(local) = raw_str.strip_prefix(r"\\?\") {
        local.to_string()
    } else {
        raw_str.into_owned()
    };
    if clean.is_empty() || clean.contains('"') || clean.chars().any(|c| c.is_control()) {
        return Err("Resolved path is invalid.".to_string());
    }
    Ok((clean, is_file))
}

fn open_path_in_explorer_sync(path: &str) -> Result<(), String> {
    let (clean_path, is_file) = normalize_explorer_path(path)?;

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;

        let system_root = std::env::var_os("SystemRoot")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
        let explorer = system_root.join("explorer.exe");
        if !explorer.is_file() {
            return Err("Windows Explorer executable was not found.".to_string());
        }

        let mut cmd = std::process::Command::new(explorer);
        if is_file {
            cmd.raw_arg(format!("/select,\"{clean_path}\""));
        } else {
            cmd.arg(&clean_path);
        }
        cmd.spawn()
            .map_err(|e| format!("Failed launching Explorer: {e}"))?;
        Ok(())
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = (clean_path, is_file);
        Err("Explorer integration is only supported on Windows.".to_string())
    }
}

#[tauri::command]
async fn open_path_in_explorer(path: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || open_path_in_explorer_sync(&path))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn sync_taskbar_widget_settings(config: TaskbarWidgetConfig) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        taskbar_widget::apply_config(config);
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn apply_global_shortcuts(
    config: GlobalShortcutsConfig,
) -> Result<GlobalShortcutsStatus, String> {
    tauri::async_runtime::spawn_blocking(move || shortcuts::apply(config))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
fn get_global_shortcuts_status() -> GlobalShortcutsStatus {
    shortcuts::current_status()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let is_minimized = args.iter().any(|arg| arg == "--minimized");

    let _single_instance_guard = match single_instance::acquire_or_activate(is_minimized) {
        single_instance::SingleInstanceOutcome::Primary(guard) => guard,
        single_instance::SingleInstanceOutcome::ActivatedExisting => return,
    };

    let conn_state = PipeConnectionState::new();
    let alerts_state = PendingAlertsState::new();
    let tray_state = TrayRuntimeState::new();

    let conn_setup = conn_state.clone();
    let alerts_setup = alerts_state.clone();
    let tray_setup = tray_state.clone();

    let builder = tauri::Builder::default()
        .manage(conn_state)
        .manage(alerts_state)
        .manage(tray_state)
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            Some(vec!["--minimized"]),
        ))
        .invoke_handler(tauri::generate_handler![
            ipc_request,
            get_host_status,
            trigger_service_action,
            sync_ui_tray_preferences,
            set_windows_autostart,
            get_pending_alerts,
            resolve_ask_to_connect,
            resolve_quota_alert,
            dismiss_alert_popup,
            preview_alert_popup,
            show_main_dashboard,
            finish_splash,
            check_for_app_update,
            download_and_install_update,
            apply_global_shortcuts,
            get_global_shortcuts_status,
            get_app_version,
            open_path_in_explorer,
            sync_taskbar_widget_settings,
        ])
        .setup(move |app| {
            LAUNCHED_MINIMIZED.store(is_minimized, Ordering::SeqCst);
            single_instance::spawn_activation_listener(app.handle().clone());

            if let Some(main_window) = app.get_webview_window("main") {
                if is_minimized {
                    let _ = main_window.hide();
                    reveal_main_and_close_splash(app.handle());
                } else {
                    let app_failsafe = app.handle().clone();
                    tauri::async_runtime::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(2500)).await;
                        reveal_main_and_close_splash(&app_failsafe);
                    });
                }

                let app_close = app.handle().clone();
                let win_clone = main_window.clone();
                main_window.on_window_event(move |event| {
                    if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                        if IS_QUITTING.load(Ordering::SeqCst) {
                            return;
                        }
                        api.prevent_close();
                        // Dispatch hide onto the next event-loop tick so Windows/WebView2 never drops or deadlocks the close click.
                        let win_hide = win_clone.clone();
                        if app_close
                            .run_on_main_thread(move || {
                                let _ = win_hide.hide();
                            })
                            .is_err()
                        {
                            let _ = win_clone.hide();
                        }
                    }
                });
            }

            tray::setup_tray(app, tray_setup.clone())?;
            tray_setup.update_from_settings(
                app.handle(),
                &AppSettings {
                    taskbar_widget_enabled: false,
                    ..AppSettings::default()
                },
            );
            taskbar_widget::spawn_worker(
                app.handle().clone(),
                tray_setup.clone(),
                TaskbarWidgetConfig {
                    enabled: false,
                    ..TaskbarWidgetConfig::default()
                },
            );
            shortcuts::spawn_worker(
                app.handle().clone(),
                tray_setup.clone(),
                GlobalShortcutsConfig::default(),
            );

            ipc_client::spawn_event_subscriber(
                app.handle().clone(),
                conn_setup,
                alerts_setup,
                tray_setup,
            );

            Ok(())
        });

    let app = match builder.build(tauri::generate_context!()) {
        Ok(app) => app,
        Err(err) => {
            let _ = std::fs::write(
                std::env::temp_dir().join("netlock_tauri_boot_err.log"),
                format!("Tauri build failed: {err:?}\n"),
            );
            return;
        }
    };

    app.run(|_app_handle, event| {
        if let tauri::RunEvent::ExitRequested { api, .. } = event {
            if !IS_QUITTING.load(Ordering::SeqCst) {
                api.prevent_exit();
            } else {
                taskbar_widget::shutdown();
                shortcuts::shutdown();
            }
        } else if let tauri::RunEvent::Exit = event {
            taskbar_widget::shutdown();
            shortcuts::shutdown();
            tray::clear_main_thread_handles();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::normalize_explorer_path;

    #[test]
    fn validates_and_normalizes_explorer_paths_safely() {
        assert!(normalize_explorer_path("").is_err());
        assert!(normalize_explorer_path("relative\\path.exe").is_err());
        assert!(normalize_explorer_path(r#"C:\Windows\"calc.exe"#).is_err());
        assert!(normalize_explorer_path("C:\\Windows\nnotepad.exe").is_err());

        let temp_dir = std::env::temp_dir().join(format!("netlock_explorer_test_{}", std::process::id()));
        std::fs::create_dir_all(&temp_dir).expect("create temp dir");
        let temp_file = temp_dir.join("sample.txt");
        std::fs::write(&temp_file, b"ok").expect("write temp file");

        let (dir_str, is_file_dir) =
            normalize_explorer_path(&temp_dir.to_string_lossy()).expect("dir valid");
        assert!(!is_file_dir);
        assert!(!dir_str.starts_with(r"\\?\"));

        let (file_str, is_file_file) =
            normalize_explorer_path(&temp_file.to_string_lossy()).expect("file valid");
        assert!(is_file_file);
        assert!(!file_str.starts_with(r"\\?\"));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
