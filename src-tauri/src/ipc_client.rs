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
use crate::taskbar_widget;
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
async fn read_bounded_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<usize, PipeError> {
    use tokio::io::AsyncBufReadExt;
    out.clear();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(out.len());
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if out.len().saturating_add(take) > max_bytes {
                reader.consume(take);
                return Err(PipeError::Codec(netlock_ipc::IpcCodecError::FrameTooLarge(
                    out.len().saturating_add(take),
                )));
            }
            out.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(out.len());
        }
        let len = available.len();
        if out.len().saturating_add(len) > max_bytes {
            return Err(PipeError::Codec(netlock_ipc::IpcCodecError::FrameTooLarge(
                out.len().saturating_add(len),
            )));
        }
        out.extend_from_slice(available);
        reader.consume(len);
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
    use tokio::io::{AsyncWriteExt, BufReader};

    let req_id = Uuid::new_v4().to_string();
    let msg = IpcClientMessage {
        id: req_id.clone(),
        request,
    };
    let line = encode_line(&msg)?;
    let max_frame = MAX_IPC_FRAME_BYTES.saturating_add(1);

    let fut = async move {
        let client = open_named_pipe().await?;
        let (read_half, mut write_half) = tokio::io::split(client);
        write_half.write_all(line.as_bytes()).await?;
        write_half.flush().await?;

        let mut reader = BufReader::new(read_half);
        let mut resp_bytes = Vec::with_capacity(4096);
        loop {
            let bytes = read_bounded_line(&mut reader, &mut resp_bytes, max_frame).await?;
            if bytes == 0 {
                return Err(PipeError::ServiceUnavailable(
                    "Named pipe closed before response was received.".to_string(),
                ));
            }
            let resp_str = std::str::from_utf8(&resp_bytes)
                .map_err(|e| PipeError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e)))?;
            if resp_str.trim().is_empty() {
                continue;
            }
            match decode_server_message(resp_str)? {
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
    use tokio::io::{AsyncWriteExt, BufReader};

    let max_frame = MAX_IPC_FRAME_BYTES.saturating_add(1);

    tauri::async_runtime::spawn(async move {
        loop {
            let client = match tokio::time::timeout(Duration::from_secs(5), open_named_pipe()).await {
                Ok(Ok(c)) => c,
                Ok(Err(PipeError::AccessDenied(msg))) => {
                    conn_state.set_status(&app, false, "access_denied", Some(msg));
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    continue;
                }
                Ok(Err(err)) => {
                    conn_state.set_status(&app, false, "disconnected", Some(err.to_string()));
                    tokio::time::sleep(Duration::from_millis(1800)).await;
                    continue;
                }
                Err(_) => {
                    conn_state.set_status(
                        &app,
                        false,
                        "timeout",
                        Some("Timed out opening NetLockService named pipe.".to_string()),
                    );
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
                    conn_state.set_status(&app, false, "protocol_error", Some(e.to_string()));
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
            if let Err(e) = write_half.flush().await {
                conn_state.set_status(&app, false, "disconnected", Some(e.to_string()));
                tokio::time::sleep(Duration::from_millis(1500)).await;
                continue;
            }

            let mut reader = BufReader::new(read_half);
            let mut line_bytes = Vec::with_capacity(4096);
            let mut pending_events = Vec::new();

            // Only transition to "connected" after SubscribeEvents receives an ok response.
            let ack_res = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let n = read_bounded_line(&mut reader, &mut line_bytes, max_frame).await?;
                    if n == 0 {
                        return Err(PipeError::ServiceUnavailable(
                            "Service closed pipe before acknowledging subscription.".to_string(),
                        ));
                    }
                    let line_str = std::str::from_utf8(&line_bytes).map_err(|e| {
                        PipeError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e))
                    })?;
                    if line_str.trim().is_empty() {
                        continue;
                    }
                    match decode_server_message(line_str)? {
                        IpcServerMessage::Response {
                            id, ok, error, ..
                        } if id == sub_id => {
                            if ok {
                                return Ok(());
                            }
                            let err = error.unwrap_or_else(|| {
                                netlock_ipc::IpcError::new(
                                    "subscribe_failed",
                                    "Service rejected SubscribeEvents request",
                                )
                            });
                            return Err(PipeError::Remote {
                                code: err.code,
                                message: err.message,
                            });
                        }
                        IpcServerMessage::Event { event } => {
                            pending_events.push(event);
                        }
                        IpcServerMessage::Response { .. } => continue,
                    }
                }
            })
            .await;

            match ack_res {
                Ok(Ok(())) => {
                    conn_state.set_status(&app, true, "connected", None);
                }
                Ok(Err(err)) => {
                    conn_state.set_status(&app, false, "protocol_error", Some(err.to_string()));
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                    continue;
                }
                Err(_) => {
                    conn_state.set_status(
                        &app,
                        false,
                        "timeout",
                        Some("Timed out waiting for SubscribeEvents acknowledgement.".to_string()),
                    );
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                    continue;
                }
            }

            // Replay any event frames that arrived right alongside the SubscribeEvents ack.
            for event in pending_events {
                handle_ipc_event(&app, &alerts_state, &tray_state, event);
            }

            // Sync initial lightweight snapshot to tray, native taskbar widget, and UI right after connecting.
            if let Ok(IpcResponse::Snapshot(snap)) =
                send_rpc(IpcRequest::GetSnapshotLite, 6000).await
            {
                tray_state.update_from_settings(&app, &snap.settings);
                taskbar_widget::update_from_settings(&snap.settings);
                let _ = app.emit("netlock://snapshot-synced", &snap);
            }

            loop {
                // Service emits a TrafficTick every 1s; if the pipe stays completely silent
                // for 15s (e.g., stalled handle after Sleep/Hibernate), reconnect cleanly.
                let read_res = tokio::time::timeout(
                    Duration::from_secs(15),
                    read_bounded_line(&mut reader, &mut line_bytes, max_frame),
                )
                .await;
                match read_res {
                    Err(_) => {
                        conn_state.set_status(
                            &app,
                            false,
                            "timeout",
                            Some("Service event stream timed out (reconnecting after resume).".to_string()),
                        );
                        break;
                    }
                    Ok(Ok(0)) => {
                        conn_state.set_status(
                            &app,
                            false,
                            "disconnected",
                            Some("Service event stream closed.".to_string()),
                        );
                        break;
                    }
                    Ok(Ok(_)) => {
                        let Ok(line_str) = std::str::from_utf8(&line_bytes) else {
                            continue;
                        };
                        if line_str.trim().is_empty() {
                            continue;
                        }
                        if let Ok(IpcServerMessage::Event { event }) =
                            decode_server_message(line_str)
                        {
                            handle_ipc_event(&app, &alerts_state, &tray_state, event);
                        }
                    }
                    Ok(Err(PipeError::Codec(e))) => {
                        conn_state.set_status(&app, false, "protocol_error", Some(e.to_string()));
                        break;
                    }
                    Ok(Err(e)) => {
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
        IpcEvent::TrafficTick(snap) => {
            taskbar_widget::update_traffic(snap);
        }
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
            tray_state.update_update_block(app, applied_profile.update_block_enabled);
        }
        IpcEvent::SettingsChanged(settings) => {
            tray_state.update_from_settings(app, settings);
            taskbar_widget::update_from_settings(settings);
        }
        IpcEvent::EngineStatusChanged(status) => {
            tray::update_tooltip_status(app, status.wfp_active, status.wfp_filter_count);
        }
        _ => {}
    }

    let _ = app.emit("netlock://ipc-event", event);
}
