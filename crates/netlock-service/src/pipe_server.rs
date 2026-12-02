use std::ffi::c_void;
use std::io;
use std::sync::Arc;

use netlock_ipc::{
    IpcError, IpcRequest, IpcServerMessage, MAX_IPC_FRAME_BYTES, decode_client_message,
    encode_line,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::{broadcast, mpsc, watch};
use tracing::{info, warn};
use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::core::PCWSTR;

use crate::controller::NetLockCoordinator;

/// SDDL granting GenericAll to LocalSystem (SY) and Built-in Administrators (BA),
/// and GenericRead+GenericWrite to Authenticated Users (AU) so the non-elevated Tauri UI
/// can talk to the LocalSystem service safely without exposing access to Anonymous/Everyone.
const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)";

struct PipeSecurityDescriptor {
    sd: PSECURITY_DESCRIPTOR,
}

impl Drop for PipeSecurityDescriptor {
    fn drop(&mut self) {
        if !self.sd.0.is_null() {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.sd.0)));
            }
        }
    }
}

impl PipeSecurityDescriptor {
    fn create() -> io::Result<Self> {
        let mut wide: Vec<u16> = PIPE_SDDL.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide.as_mut_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;
        }
        Ok(Self { sd })
    }

    fn as_security_attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.sd.0,
            bInheritHandle: false.into(),
        }
    }
}

fn create_pipe_instance(pipe_name: &str, first: bool) -> io::Result<NamedPipeServer> {
    let sd = PipeSecurityDescriptor::create()?;
    let mut sa = sd.as_security_attributes();
    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(first)
        .in_buffer_size(64 * 1024)
        .out_buffer_size(64 * 1024);

    unsafe {
        opts.create_with_security_attributes_raw(
            pipe_name,
            (&mut sa as *mut SECURITY_ATTRIBUTES).cast::<c_void>(),
        )
    }
}

/// Runs the async Named Pipe JSON-RPC & event push server until `shutdown_rx` signals `true`.
pub async fn run_pipe_server(
    pipe_name: String,
    coordinator: Arc<NetLockCoordinator>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let initial_server = create_pipe_instance(&pipe_name, true)?;
    info!("Named Pipe IPC server listening on {pipe_name}");

    let accept_task = tokio::spawn(async move {
        let mut server = initial_server;
        loop {
            match server.connect().await {
                Ok(()) => {
                    let connected_pipe = server;
                    server = match create_pipe_instance(&pipe_name, false) {
                        Ok(next) => next,
                        Err(err) => {
                            warn!("Failed to allocate next pipe instance: {err}");
                            return;
                        }
                    };
                    let coord = Arc::clone(&coordinator);
                    tokio::spawn(async move {
                        if let Err(err) = handle_client(connected_pipe, coord).await {
                            warn!("IPC client session ended: {err}");
                        }
                    });
                }
                Err(err) => {
                    warn!("Named pipe connect error: {err}");
                    server = match create_pipe_instance(&pipe_name, false) {
                        Ok(next) => next,
                        Err(_) => return,
                    };
                }
            }
        }
    });

    while !*shutdown_rx.borrow() {
        if shutdown_rx.changed().await.is_err() {
            break;
        }
    }
    accept_task.abort();
    let _ = accept_task.await;
    info!("Named Pipe IPC server stopped");
    Ok(())
}

async fn handle_client(
    pipe: NamedPipeServer,
    coordinator: Arc<NetLockCoordinator>,
) -> io::Result<()> {
    let (read_half, mut write_half) = tokio::io::split(pipe);
    let mut reader = BufReader::new(read_half);
    let (out_tx, mut out_rx) = mpsc::channel::<String>(256);

    let writer_task = tokio::spawn(async move {
        while let Some(line) = out_rx.recv().await {
            if write_half.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            if write_half.flush().await.is_err() {
                break;
            }
        }
    });

    let mut event_task: Option<tokio::task::JoinHandle<()>> = None;
    let mut line_buf = String::new();

    loop {
        line_buf.clear();
        let bytes_read = reader.read_line(&mut line_buf).await?;
        if bytes_read == 0 {
            break;
        }
        if bytes_read > MAX_IPC_FRAME_BYTES {
            let msg = IpcServerMessage::err(
                "unknown",
                IpcError::new("frame_too_large", "IPC frame exceeds 16 MiB limit"),
            );
            if let Ok(encoded) = encode_line(&msg) {
                let _ = out_tx.send(encoded).await;
            }
            break;
        }

        let trimmed = line_buf.trim();
        if trimmed.is_empty() {
            continue;
        }

        match decode_client_message(trimmed) {
            Ok(client_msg) => {
                let wants_subscribe = matches!(client_msg.request, IpcRequest::SubscribeEvents);
                let req_id = client_msg.id;
                let coord = Arc::clone(&coordinator);
                let resp_result =
                    tokio::task::spawn_blocking(move || coord.handle_request(client_msg.request))
                        .await;

                let server_msg = match resp_result {
                    Ok(Ok(payload)) => {
                        if wants_subscribe && event_task.is_none() {
                            let mut rx = coordinator.subscribe_events();
                            let ev_tx = out_tx.clone();
                            event_task = Some(tokio::spawn(async move {
                                loop {
                                    match rx.recv().await {
                                        Ok(event) => {
                                            if let Ok(encoded) =
                                                encode_line(&IpcServerMessage::event(event))
                                            {
                                                if ev_tx.send(encoded).await.is_err() {
                                                    break;
                                                }
                                            }
                                        }
                                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                                            warn!("IPC subscriber lagged by {skipped} events");
                                        }
                                        Err(broadcast::error::RecvError::Closed) => break,
                                    }
                                }
                            }));
                        }
                        IpcServerMessage::ok(req_id, payload)
                    }
                    Ok(Err(err)) => IpcServerMessage::err(req_id, err),
                    Err(join_err) => IpcServerMessage::err(
                        req_id,
                        IpcError::new("internal_error", join_err.to_string()),
                    ),
                };

                if let Ok(encoded) = encode_line(&server_msg) {
                    if out_tx.send(encoded).await.is_err() {
                        break;
                    }
                }
            }
            Err(parse_err) => {
                let msg = IpcServerMessage::err(
                    "unknown",
                    IpcError::new("invalid_request", parse_err.to_string()),
                );
                if let Ok(encoded) = encode_line(&msg) {
                    if out_tx.send(encoded).await.is_err() {
                        break;
                    }
                }
            }
        }
    }

    if let Some(ev_handle) = event_task {
        ev_handle.abort();
        let _ = ev_handle.await;
    }
    drop(out_tx);
    let _ = writer_task.await;
    Ok(())
}
