use std::sync::{Arc, Mutex};
use std::time::Duration;
use netlock_ipc::{
    decode_server_message, encode_line, IpcClientMessage, IpcEvent, IpcRequest, IpcResponse,
    IpcServerMessage, MAX_IPC_FRAME_BYTES, PIPE_NAME,
};
use serde::Serialize;
use tauri::{AppHandle, Emitter};
use thiserror::Error;
use uuid::Uuid;

use crate::alerts::{self, PendingAlertsState};
use crate::tray::{self, TrayRuntimeState};

#[derive(Debug, Error)]
pub enum PipeError {
    #[error("NetLockService pipe is unavailable ({0})")]
    ServiceUnavailable(String),
    #[error("Access denied to NetLockService pipe ({0})")]
    AccessDenied(String),
    #[error("IPC request timed out after {0} ms")]
    Timeout(u64),
    #[error("IPC codec error: {0}")]
    Codec(#[from] netlock_ipc::IpcCodecError),
    #[error("Service returned error [{code}]: {message}")]
    Remote { code: String, message: String },
    #[error("Unexpected IPC response payload")]
    UnexpectedResponse,
    #[error("Pipe I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct ConnectionSnapshot {
    pub connected: bool,
    pub pipe_name: String,
    pub status_kind: String,
    pub last_error: Option<String>,
}

#[derive(Clone)]
pub struct PipeConnectionState {
    inner: Arc<Mutex<ConnectionSnapshot>>,
}

impl Default for PipeConnectionState {
    fn default() -> Self {
        Self::new()
    }
}

impl PipeConnectionState {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(ConnectionSnapshot {
                connected: false,
                pipe_name: PIPE_NAME.to_string(),
                status_kind: "connecting".to_string(),
                last_error: None,
            })),
        }
    }

    pub fn snapshot(&self) -> ConnectionSnapshot {
        match self.inner.lock() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        }
    }

    pub fn set_status(
        &self,
        app: &AppHandle,
        connected: bool,
        status_kind: &str,
        last_error: Option<String>,
    ) {
        let next = {
            let mut g = match self.inner.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            let changed = g.connected != connected
                || g.status_kind != status_kind
                || g.last_error != last_error;
            g.connected = connected;
            g.status_kind = status_kind.to_string();
            g.last_error = last_error;
            if !changed {
                return;
            }
            g.clone()
        };
        let _ = app.emit("netlock://connection-state", next);
    }
}

#[cfg(target_os = "windows")]
async fn open_named_pipe() -> Result<tokio::net::windows::named_pipe::NamedPipeClient, PipeError> {
    use tokio::net::windows::named_pipe::ClientOptions;

    const ERROR_PIPE_BUSY: i32 = 231;
    let mut attempts = 0usize;

    loop {
        match ClientOptions::new().open(PIPE_NAME) {
            Ok(client) => return Ok(client),
            Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempts < 12 => {
                attempts += 1;
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            Err(err) => {
                return match err.kind() {
                    std::io::ErrorKind::NotFound => Err(PipeError::ServiceUnavailable(
                        "NetLockService named pipe is not active yet.".to_string(),
                    )),
                    std::io::ErrorKind::PermissionDenied => {
                        Err(PipeError::AccessDenied(err.to_string()))
                    }
                    _ => Err(PipeError::ServiceUnavailable(err.to_string())),
                };
            }
        }
    }
}

#[cfg(target_os = "windows")]
pub async fn send_rpc(request: IpcRequest, timeout_ms: u64) -> Result<IpcResponse, PipeError> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let client = open_named_pipe().await?;
    let req_id = Uuid::new_v4().to_string();
    let msg = IpcClientMessage {
        id: req_id.clone(),
        request,
    };
    let line = encode_line(&msg)?;

    let fut = async move {
        let (read_half, mut write_half) = tokio::io::split(client);
        write_half.write_all(line.as_bytes()).await?;
        write_half.flush().await?;

        let mut reader = BufReader::new(read_half);
        let mut resp_buf = String::new();
        loop {
            resp_buf.clear();
            let bytes = reader.read_line(&mut resp_buf).await?;
            if bytes == 0 {
                return Err(PipeError::ServiceUnavailable(
                    "Named pipe closed before response was received.".to_string(),
                ));
            }
            if resp_buf.len() > MAX_IPC_FRAME_BYTES {
                return Err(PipeError::Codec(netlock_ipc::IpcCodecError::FrameTooLarge(
                    resp_buf.len(),
                )));
            }
            if resp_buf.trim().is_empty() {
                continue;
            }
            match decode_server_message(&resp_buf)? {
                IpcServerMessage::Response {
                    id,
                    ok,
                    payload,
                    error,
                } if id == req_id => {
                    if ok {
                        return payload.ok_or(PipeError::UnexpectedResponse);
                    }
                    let err = error.unwrap_or_else(|| {
                        netlock_ipc::IpcError::new("unknown", "Unknown service IPC error")
                    });
                    return Err(PipeError::Remote {
                        code: err.code,
                        message: err.message,
                    });
                }
                IpcServerMessage::Response { .. } | IpcServerMessage::Event { .. } => {
                    continue;
                }
            }
        }
    };

    tokio::time::timeout(Duration::from_millis(timeout_ms), fut)
        .await
        .map_err(|_| PipeError::Timeout(timeout_ms))?
}

#[cfg(not(target_os = "windows"))]
pub async fn send_rpc(_request: IpcRequest, _timeout_ms: u64) -> Result<IpcResponse, PipeError> {
    Err(PipeError::ServiceUnavailable(
        "Windows Named Pipes are only available on Windows".to_string(),
    ))
}

#[cfg(target_os = "windows")]
pub fn spawn_event_subscriber(
    app: AppHandle,
    conn_state: PipeConnectionState,
    alerts_state: PendingAlertsState,
    tray_state: TrayRuntimeState,
) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    tauri::async_runtime::spawn(async move {
        loop {
            let client = match open_named_pipe().await {
                Ok(c) => c,
                Err(PipeError::AccessDenied(msg)) => {
                    conn_state.set_status(&app, false, "access_denied", Some(msg));
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    continue;
                }
                Err(err) => {
                    conn_state.set_status(&app, false, "disconnected", Some(err.to_string()));
                    tokio::time::sleep(Duration::from_millis(1800)).await;
                    continue;
                }
            };

            let sub_id = Uuid::new_v4().to_string();
            let sub_msg = IpcClientMessage {
                id: sub_id.clone(),
                request: IpcRequest::SubscribeEvents,
            };
            let encoded = match encode_line(&sub_msg) {
                Ok(s) => s,
                Err(e) => {
                    conn_state.set_status(&app, false, "error", Some(e.to_string()));
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    continue;
                }
            };

            let (read_half, mut write_half) = tokio::io::split(client);
            if let Err(e) = write_half.write_all(encoded.as_bytes()).await {
                conn_state.set_status(&app, false, "disconnected", Some(e.to_string()));
                tokio::time::sleep(Duration::from_millis(1500)).await;
                continue;
            }
            let _ = write_half.flush().await;

            conn_state.set_status(&app, true, "connected", None);

            // Sync initial snapshot to tray right after connecting.
            if let Ok(IpcResponse::Snapshot(snap)) = send_rpc(IpcRequest::GetSnapshot, 4000).await {
                tray_state.update_from_settings(&app, &snap.settings);
                let _ = app.emit("netlock://snapshot-synced", &snap);
            }

            let mut reader = BufReader::new(read_half);
            let mut line_buf = String::new();

            loop {
                line_buf.clear();
                match reader.read_line(&mut line_buf).await {
                    Ok(0) => {
                        conn_state.set_status(
                            &app,
                            false,
                            "disconnected",
                            Some("Service event stream closed.".to_string()),
                        );
                        break;
                    }
                    Ok(_) => {
                        if line_buf.len() > MAX_IPC_FRAME_BYTES || line_buf.trim().is_empty() {
                            continue;
                        }
                        if let Ok(IpcServerMessage::Event { event }) =
                            decode_server_message(&line_buf)
                        {
                            handle_ipc_event(&app, &alerts_state, &tray_state, event);
                        }
                    }
                    Err(e) => {
                        conn_state.set_status(&app, false, "disconnected", Some(e.to_string()));
                        break;
                    }
                }
            }

            tokio::time::sleep(Duration::from_millis(1200)).await;
        }
    });
}

#[cfg(not(target_os = "windows"))]
pub fn spawn_event_subscriber(
    _app: AppHandle,
    _conn_state: PipeConnectionState,
    _alerts_state: PendingAlertsState,
    _tray_state: TrayRuntimeState,
) {
}

fn handle_ipc_event(
    app: &AppHandle,
    alerts_state: &PendingAlertsState,
    tray_state: &TrayRuntimeState,
    event: IpcEvent,
) {
    match &event {
        IpcEvent::AskToConnect(prompt) => {
            alerts::push_ask_to_connect(app, alerts_state, prompt.clone());
        }
        IpcEvent::QuotaThresholdReached(alert) => {
            alerts::push_quota_alert(app, alerts_state, alert.clone());
        }
        IpcEvent::NetworkChanged { applied_profile, .. } => {
            if let Some(mode) = applied_profile.auto_switch_mode {
                tray_state.update_mode(app, mode);
            }
            if applied_profile.update_block_enabled {
                tray_state.update_update_block(app, true);
            }
        }
        IpcEvent::SettingsChanged(settings) => {
            tray_state.update_from_settings(app, settings);
        }
        IpcEvent::EngineStatusChanged(status) => {
            tray::update_tooltip_status(app, status.wfp_active, status.wfp_filter_count);
        }
        _ => {}
    }

    let _ = app.emit("netlock://ipc-event", event);
}
