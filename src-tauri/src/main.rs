#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod alerts;
mod ipc_client;
mod service_manager;
mod shortcuts;
mod single_instance;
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
                }
                IpcResponse::Settings(settings) => {
                    tray_state.update_from_settings(&app, settings);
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
                _ => {}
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
fn trigger_service_action(app: AppHandle, action: ServiceAction) -> Result<String, String> {
    let is_full_uninstall = matches!(action, ServiceAction::FullUninstallApp);
    if is_full_uninstall {
        let _ = app.autolaunch().disable();
    }
    let res_dir = app.path().resource_dir().ok();
    let result = service_manager::execute_service_action(action, res_dir.as_deref())?;
    if is_full_uninstall && result.contains("uninstall.exe") {
        IS_QUITTING.store(true, Ordering::SeqCst);
        let app_quit = app.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_millis(350)).await;
            let _ = app_quit.remove_tray_by_id("main_tray");
            app_quit.exit(0);
        });
    }
    Ok(result)
}

#[tauri::command]
fn sync_ui_tray_preferences(
    app: AppHandle,
    tray_state: State<'_, TrayRuntimeState>,
    locale: String,
    firewall_mode: Option<FirewallMode>,
    windows_update_block_enabled: Option<bool>,
) {
    if let Some(mode) = firewall_mode {
        tray_state.update_mode(&app, mode);
    }
    if let Some(wb) = windows_update_block_enabled {
        tray_state.update_update_block(&app, wb);
    }
    tray_state.update_locale_and_autostart(&app, &locale);
}

#[tauri::command]
fn set_windows_autostart(
    app: AppHandle,
    tray_state: State<'_, TrayRuntimeState>,
    enabled: bool,
    locale: Option<String>,
) -> Result<bool, String> {
    let launcher = app.autolaunch();
    if enabled {
        launcher.enable().map_err(|e| e.to_string())?;
    } else {
        launcher.disable().map_err(|e| e.to_string())?;
    }
    let current = launcher.is_enabled().unwrap_or(enabled);
    tray_state.update_locale_and_autostart(&app, locale.as_deref().unwrap_or("ar"));
    Ok(current)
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
    let snap = alerts_state.remove_ask(&prompt_id);
    alerts::sync_alert_popup_window(&app, &snap, false)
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
    let snap = alerts_state.remove_quota(&alert_id);
    alerts::sync_alert_popup_window(&app, &snap, false)
}

#[tauri::command]
async fn dismiss_alert_popup(
    app: AppHandle,
    alerts_state: State<'_, PendingAlertsState>,
) -> Result<(), String> {
    let snap = alerts_state.clear_all();
    alerts::sync_alert_popup_window(&app, &snap, false)
}

#[tauri::command]
async fn preview_alert_popup(
    app: AppHandle,
    alerts_state: State<'_, PendingAlertsState>,
    kind: String,
) -> Result<(), String> {
    let now = chrono::Utc::now();
    if kind == "quota" {
        alerts::push_quota_alert_with_focus(
            &app,
            &alerts_state,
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
        )?;
    } else {
        alerts::push_ask_to_connect_with_focus(
            &app,
            &alerts_state,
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
            },
            true,
        )?;
    }
    Ok(())
}

static SPLASH_FINISHED: AtomicBool = AtomicBool::new(false);
static LAUNCHED_MINIMIZED: AtomicBool = AtomicBool::new(false);

pub fn reveal_main_and_close_splash(app: &AppHandle) {
    if SPLASH_FINISHED.swap(true, Ordering::SeqCst) {
        return;
    }
    if let Some(splash) = app.get_webview_window("splash") {
        let _ = splash.close();
    }
    if !LAUNCHED_MINIMIZED.load(Ordering::SeqCst) {
        if let Some(main_window) = app.get_webview_window("main") {
            let _ = main_window.show();
            let _ = main_window.unminimize();
            let _ = main_window.set_focus();
        }
    }
}

#[tauri::command]
fn finish_splash(app: AppHandle) {
    reveal_main_and_close_splash(&app);
}

#[tauri::command]
fn show_main_dashboard(app: AppHandle) {
    LAUNCHED_MINIMIZED.store(false, Ordering::SeqCst);
    reveal_main_and_close_splash(&app);
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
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
    shortcuts::shutdown();
    let app_quit = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let _ = app_quit.remove_tray_by_id("main_tray");
        app_quit.exit(0);
    });

    Ok(dest.to_string_lossy().to_string())
}

#[tauri::command]
fn apply_global_shortcuts(config: GlobalShortcutsConfig) -> Result<GlobalShortcutsStatus, String> {
    shortcuts::apply(config)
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

                let win_clone = main_window.clone();
                main_window.on_window_event(move |event| {
                    if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                        api.prevent_close();
                        let _ = win_clone.hide();
                    }
                });
            }

            tray::setup_tray(app, tray_setup.clone())?;
            tray_setup.update_from_settings(app.handle(), &AppSettings::default());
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
                shortcuts::shutdown();
            }
        }
    });
}
