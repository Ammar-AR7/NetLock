use std::sync::{Arc, Mutex, OnceLock};
use netlock_ipc::{AskToConnectPrompt, QuotaAlertPayload};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, WebviewUrl, WebviewWindowBuilder};

const MAX_PENDING_ALERTS: usize = 40;

static POPUP_WINDOW_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn popup_window_lock() -> &'static Mutex<()> {
    POPUP_WINDOW_LOCK.get_or_init(|| Mutex::new(()))
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PendingAlertsSnapshot {
    pub ask_prompts: Vec<AskToConnectPrompt>,
    pub quota_alerts: Vec<QuotaAlertPayload>,
}

#[derive(Clone, Default)]
pub struct PendingAlertsState {
    inner: Arc<Mutex<PendingAlertsSnapshot>>,
}

impl PendingAlertsState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> PendingAlertsSnapshot {
        match self.inner.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    pub fn push_ask(&self, prompt: AskToConnectPrompt) -> PendingAlertsSnapshot {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if !guard.ask_prompts.iter().any(|p| p.prompt_id == prompt.prompt_id) {
            if guard.ask_prompts.len() >= MAX_PENDING_ALERTS {
                guard.ask_prompts.remove(0);
            }
            guard.ask_prompts.push(prompt);
        }
        guard.clone()
    }

    pub fn push_quota(&self, alert: QuotaAlertPayload) -> PendingAlertsSnapshot {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if !guard.quota_alerts.iter().any(|a| a.alert_id == alert.alert_id) {
            if guard.quota_alerts.len() >= MAX_PENDING_ALERTS {
                guard.quota_alerts.remove(0);
            }
            guard.quota_alerts.push(alert);
        }
        guard.clone()
    }

    pub fn remove_ask(&self, prompt_id: &str) -> PendingAlertsSnapshot {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        guard.ask_prompts.retain(|p| p.prompt_id != prompt_id);
        guard.clone()
    }

    pub fn remove_quota(&self, alert_id: &str) -> PendingAlertsSnapshot {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        guard.quota_alerts.retain(|a| a.alert_id != alert_id);
        guard.clone()
    }

    pub fn clear_all(&self) -> PendingAlertsSnapshot {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        guard.ask_prompts.clear();
        guard.quota_alerts.clear();
        guard.clone()
    }
}

fn position_popup_bottom_right(app: &AppHandle, popup: &tauri::WebviewWindow, width: f64, height: f64) {
    if let Ok(Some(monitor)) = app.primary_monitor() {
        let work = monitor.work_area();
        let scale = monitor.scale_factor();
        let win_w = (width * scale).round() as i32;
        let win_h = (height * scale).round() as i32;
        let margin_right = (16.0 * scale).round() as i32;
        let margin_bottom = (16.0 * scale).round() as i32;
        let x = work.position.x + (work.size.width as i32) - win_w - margin_right;
        let y = work.position.y + (work.size.height as i32) - win_h - margin_bottom;
        let min_x = work.position.x;
        let min_y = work.position.y;
        let _ = popup.set_position(tauri::PhysicalPosition::new(x.max(min_x), y.max(min_y)));
    }
}

/// Synchronizes the `alert-popup` window with `snapshot`.
/// Always run this on a blocking thread (never directly on a Tokio worker thread)
/// because `primary_monitor()` and `WebviewWindowBuilder::build()` wait on the main thread.
pub fn sync_alert_popup_window(
    app: &AppHandle,
    state: &PendingAlertsState,
    _snapshot: &PendingAlertsSnapshot,
    focus: bool,
) -> Result<(), String> {
    let _popup_guard = match popup_window_lock().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };

    let fresh_snapshot = state.snapshot();
    let _ = app.emit("netlock://alerts-updated", &fresh_snapshot);

    let has_alerts =
        !fresh_snapshot.ask_prompts.is_empty() || !fresh_snapshot.quota_alerts.is_empty();
    if !has_alerts {
        if let Some(popup) = app.get_webview_window("alert-popup") {
            let _ = popup.hide();
        }
        return Ok(());
    }

    let win_w = 492.0;
    let win_h = 368.0;

    if let Some(existing) = app.get_webview_window("alert-popup") {
        let _ = existing.set_size(tauri::LogicalSize::new(win_w, win_h));
        position_popup_bottom_right(app, &existing, win_w, win_h);
        let _ = existing.set_always_on_top(true);
        if focus {
            let _ = existing.unminimize();
        }
        let _ = existing.show();
        if focus {
            let _ = existing.set_focus();
        }
        return Ok(());
    }

    let popup = WebviewWindowBuilder::new(
        app,
        "alert-popup",
        WebviewUrl::App("index.html?view=alert".into()),
    )
    .title("NetLock Alert")
    .inner_size(win_w, win_h)
    .resizable(false)
    .decorations(false)
    .always_on_top(true)
    .skip_taskbar(true)
    .focused(focus)
    .visible(false)
    .build()
    .map_err(|e| format!("Failed to create alert-popup window: {e}"))?;

    position_popup_bottom_right(app, &popup, win_w, win_h);
    let _ = popup.set_always_on_top(true);
    if focus {
        let _ = popup.unminimize();
    }
    let _ = popup.show();
    if focus {
        let _ = popup.set_focus();
    }

    drop(_popup_guard);

    // Re-emit a fresh snapshot once after webview mounts so newly spawned alert-popup windows always hydrate without stale state.
    let app_clone = app.clone();
    let state_clone = state.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        let fresh = state_clone.snapshot();
        let _ = app_clone.emit("netlock://alerts-updated", fresh);
    });

    Ok(())
}

pub fn push_ask_to_connect_with_focus(
    app: &AppHandle,
    state: &PendingAlertsState,
    prompt: AskToConnectPrompt,
    focus: bool,
) -> Result<(), String> {
    let snap = state.push_ask(prompt);
    sync_alert_popup_window(app, state, &snap, focus)
}

pub fn push_quota_alert_with_focus(
    app: &AppHandle,
    state: &PendingAlertsState,
    alert: QuotaAlertPayload,
    focus: bool,
) -> Result<(), String> {
    let snap = state.push_quota(alert);
    sync_alert_popup_window(app, state, &snap, focus)
}

pub fn push_ask_to_connect(app: &AppHandle, state: &PendingAlertsState, prompt: AskToConnectPrompt) {
    let _ = state.push_ask(prompt);
    let app_c = app.clone();
    let state_c = state.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let fresh = state_c.snapshot();
        let _ = sync_alert_popup_window(&app_c, &state_c, &fresh, false);
    });
}

pub fn push_quota_alert(app: &AppHandle, state: &PendingAlertsState, alert: QuotaAlertPayload) {
    let _ = state.push_quota(alert);
    let app_c = app.clone();
    let state_c = state.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let fresh = state_c.snapshot();
        let _ = sync_alert_popup_window(&app_c, &state_c, &fresh, false);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use netlock_domain::{QuotaAction, QuotaPeriod};

    #[test]
    fn alerts_queue_deduplicates_and_removes() {
        let state = PendingAlertsState::new();
        let now = Utc::now();
        let ask = AskToConnectPrompt {
            prompt_id: "p1".into(),
            timestamp: now,
            app_id: "app1".into(),
            family_id: "fam1".into(),
            app_name: "demo.exe".into(),
            exe_path: r"C:\demo.exe".into(),
            publisher: None,
            icon_base64: None,
            remote_addr: "1.1.1.1".into(),
            remote_port: 443,
            protocol: "TCP".into(),
            network_profile_id: "__default_unknown__".into(),
            network_name: "Wi-Fi".into(),
            family_member_count: 1,
            install_dir: Some(r"C:\".into()),
            reason: "outbound_attempt".into(),
            is_new_install: false,
            network_capable: true,
        };
        state.push_ask(ask.clone());
        let snap = state.push_ask(ask);
        assert_eq!(snap.ask_prompts.len(), 1);

        let quota = QuotaAlertPayload {
            alert_id: "q1".into(),
            timestamp: now,
            profile_id: "prof1".into(),
            profile_name: "Home Wi-Fi".into(),
            period: QuotaPeriod::Daily,
            action: QuotaAction::AskCutContinue,
            bytes_used: 500,
            quota_limit_bytes: 400,
        };
        let snap = state.push_quota(quota);
        assert_eq!(snap.quota_alerts.len(), 1);

        let after = state.remove_ask("p1");
        assert!(after.ask_prompts.is_empty());
        assert_eq!(after.quota_alerts.len(), 1);
    }
}
