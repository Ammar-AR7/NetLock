use std::ffi::c_void;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use netlock_ipc::{
    IpcError, IpcRequest, IpcServerMessage, MAX_IPC_FRAME_BYTES, decode_client_message,
    encode_line,
};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::{Semaphore, broadcast, mpsc, watch};
use tokio::task::JoinSet;
use tracing::{info, warn};
use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::core::PCWSTR;

use crate::controller::NetLockCoordinator;

/// SDDL granting GenericAll to LocalSystem (SY) and Built-in Administrators (BA),
/// and explicit read/write access (0x0012019B) to Interactive Users (IU):
///   FILE_READ_DATA (0x1) | FILE_WRITE_DATA (0x2) | FILE_READ_EA (0x8) | FILE_WRITE_EA (0x10)
///   | FILE_READ_ATTRIBUTES (0x80) | FILE_WRITE_ATTRIBUTES (0x100)
///   | READ_CONTROL (0x20000) | SYNCHRONIZE (0x100000) = 0x0012019B.
/// `FILE_CREATE_PIPE_INSTANCE` (0x4, aliased with FILE_APPEND_DATA) is intentionally excluded
/// so non-elevated interactive clients can connect without being able to spawn rogue pipe instances.
const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019b;;;IU)";
const MAX_CONCURRENT_CLIENTS: usize = 16;
const PIPE_MAX_INSTANCES: usize = 24;
const CLIENT_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

enum Either<A, B> {
    Left(A),
    Right(B),
}

async fn select_either<A, B>(left: A, right: B) -> Either<A::Output, B::Output>
where
    A: std::future::Future,
    B: std::future::Future,
{
    let mut left = Box::pin(left);
    let mut right = Box::pin(right);
    std::future::poll_fn(|cx| {
        if let std::task::Poll::Ready(val) = left.as_mut().poll(cx) {
            return std::task::Poll::Ready(Either::Left(val));
        }
        if let std::task::Poll::Ready(val) = right.as_mut().poll(cx) {
            return std::task::Poll::Ready(Either::Right(val));
        }
        std::task::Poll::Pending
    })
    .await
}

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
        .reject_remote_clients(true)
        .max_instances(PIPE_MAX_INSTANCES)
        .in_buffer_size(64 * 1024)
        .out_buffer_size(64 * 1024);

    unsafe {
        opts.create_with_security_attributes_raw(
            pipe_name,
            (&mut sa as *mut SECURITY_ATTRIBUTES).cast::<c_void>(),
        )
    }
}

async fn recreate_pipe_with_backoff(
    pipe_name: &str,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Option<NamedPipeServer> {
    let mut delay_ms = 50u64;
    loop {
        if *shutdown_rx.borrow() {
            return None;
        }
        match create_pipe_instance(pipe_name, false) {
            Ok(next) => return Some(next),
            Err(err) => {
                warn!("Failed to allocate next pipe instance (retrying in {delay_ms}ms): {err}");
                if let Either::Right(res) = select_either(
                    tokio::time::sleep(Duration::from_millis(delay_ms)),
                    shutdown_rx.changed(),
                )
                .await
                {
                    if res.is_err() || *shutdown_rx.borrow() {
                        return None;
                    }
                }
                delay_ms = (delay_ms * 2).min(1000);
            }
        }
    }
}

async fn wait_for_shutdown(shutdown_rx: &mut watch::Receiver<bool>) {
    while !*shutdown_rx.borrow() {
        if shutdown_rx.changed().await.is_err() {
            break;
        }
    }
}

/// Runs the async Named Pipe JSON-RPC & event push server until `shutdown_rx` signals `true`.
/// Calls `on_ready` right after the initial pipe instance is created and listening.
pub async fn run_pipe_server<F>(
    pipe_name: String,
    coordinator: Arc<NetLockCoordinator>,
    mut shutdown_rx: watch::Receiver<bool>,
    on_ready: F,
) -> io::Result<()>
where
    F: FnOnce() + Send,
{
    let initial_server = create_pipe_instance(&pipe_name, true)?;
    info!("Named Pipe IPC server listening on {pipe_name}");
    on_ready();

    let client_slots = Arc::new(Semaphore::new(MAX_CONCURRENT_CLIENTS));
    let mut client_tasks: JoinSet<()> = JoinSet::new();
    let mut server = initial_server;
    let mut connect_err_backoff_ms = 50u64;

    loop {
        while client_tasks.try_join_next().is_some() {}

        let mut connect_shutdown = shutdown_rx.clone();
        let connect_res = match select_either(
            server.connect(),
            wait_for_shutdown(&mut connect_shutdown),
        )
        .await
        {
            Either::Left(res) => res,
            Either::Right(()) => break,
        };

        match connect_res {
            Ok(()) => {
                connect_err_backoff_ms = 50;
                let connected_pipe = server;
                match Arc::clone(&client_slots).try_acquire_owned() {
                    Ok(permit) => {
                        let coord = Arc::clone(&coordinator);
                        let client_shutdown = shutdown_rx.clone();
                        client_tasks.spawn(async move {
                            let _permit = permit;
                            if let Err(err) =
                                handle_client(connected_pipe, coord, client_shutdown).await
                            {
                                warn!("IPC client session ended: {err}");
                            }
                        });
                    }
                    Err(_) => {
                        warn!(
                            "Rejecting IPC client: concurrent client cap ({MAX_CONCURRENT_CLIENTS}) reached"
                        );
                        drop(connected_pipe);
                    }
                }

                server = match recreate_pipe_with_backoff(&pipe_name, &mut shutdown_rx).await {
                    Some(next) => next,
                    None => break,
                };
            }
            Err(err) => {
                warn!(
                    "Named pipe connect error (backing off {connect_err_backoff_ms}ms): {err}"
                );
                if matches!(
                    select_either(
                        tokio::time::sleep(Duration::from_millis(connect_err_backoff_ms)),
                        wait_for_shutdown(&mut shutdown_rx),
                    )
                    .await,
                    Either::Right(())
                ) {
                    break;
                }
                connect_err_backoff_ms = (connect_err_backoff_ms * 2).min(1000);
                server = match recreate_pipe_with_backoff(&pipe_name, &mut shutdown_rx).await {
                    Some(next) => next,
                    None => break,
                };
            }
        }
    }

    // Drain active client tasks cleanly before returning
    let drain_deadline = tokio::time::Instant::now() + CLIENT_DRAIN_TIMEOUT;
    loop {
        if client_tasks.is_empty() {
            break;
        }
        let now = tokio::time::Instant::now();
        if now >= drain_deadline {
            warn!(
                "Aborting {} remaining IPC client task(s) after drain timeout",
                client_tasks.len()
            );
            client_tasks.abort_all();
            while client_tasks.join_next().await.is_some() {}
            break;
        }
        match tokio::time::timeout_at(drain_deadline, client_tasks.join_next()).await {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => {
                warn!(
                    "Aborting {} remaining IPC client task(s) after drain timeout",
                    client_tasks.len()
                );
                client_tasks.abort_all();
                while client_tasks.join_next().await.is_some() {}
                break;
            }
        }
    }

    info!("Named Pipe IPC server stopped");
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum ReadLineOutcome {
    Eof,
    Line,
    TooLarge,
}

/// Reads a single newline-delimited frame bounded strictly to `max_bytes + 1` bytes
/// so oversized/malicious inputs never exhaust memory.
async fn read_line_bounded<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<ReadLineOutcome> {
    out.clear();
    let limit = max_bytes.saturating_add(1);
    loop {
        let avail = reader.fill_buf().await?;
        if avail.is_empty() {
            return Ok(if out.is_empty() {
                ReadLineOutcome::Eof
            } else {
                ReadLineOutcome::Line
            });
        }

        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let chunk_len = pos + 1;
            if out.len().saturating_add(chunk_len) > limit {
                reader.consume(chunk_len);
                out.clear();
                return Ok(ReadLineOutcome::TooLarge);
            }
            out.extend_from_slice(&avail[..chunk_len]);
            reader.consume(chunk_len);
            return Ok(ReadLineOutcome::Line);
        }

        let avail_len = avail.len();
        if out.len().saturating_add(avail_len) > limit {
            reader.consume(avail_len);
            out.clear();
            return Ok(ReadLineOutcome::TooLarge);
        }
        out.extend_from_slice(avail);
        reader.consume(avail_len);
    }
}

async fn handle_client(
    pipe: NamedPipeServer,
    coordinator: Arc<NetLockCoordinator>,
    shutdown_rx: watch::Receiver<bool>,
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
    let mut line_buf = Vec::new();

    loop {
        let mut read_shutdown = shutdown_rx.clone();
        let read_outcome = match select_either(
            read_line_bounded(&mut reader, &mut line_buf, MAX_IPC_FRAME_BYTES),
            wait_for_shutdown(&mut read_shutdown),
        )
        .await
        {
            Either::Left(res) => res?,
            Either::Right(()) => break,
        };

        match read_outcome {
            ReadLineOutcome::Eof => break,
            ReadLineOutcome::TooLarge => {
                warn!("IPC client exceeded max frame size ({MAX_IPC_FRAME_BYTES} bytes); closing session");
                let msg = IpcServerMessage::err(
                    "unknown",
                    IpcError::new("frame_too_large", "IPC frame exceeds 16 MiB limit"),
                );
                match encode_line(&msg) {
                    Ok(encoded) => {
                        let _ = out_tx.send(encoded).await;
                    }
                    Err(enc_err) => {
                        warn!("Failed to encode frame_too_large IPC error: {enc_err}");
                    }
                }
                break;
            }
            ReadLineOutcome::Line => {}
        }

        let line_str = match std::str::from_utf8(&line_buf) {
            Ok(s) => s,
            Err(utf8_err) => {
                warn!("IPC client sent invalid UTF-8 frame: {utf8_err}");
                let msg = IpcServerMessage::err(
                    "unknown",
                    IpcError::new("invalid_request", format!("invalid UTF-8: {utf8_err}")),
                );
                match encode_line(&msg) {
                    Ok(encoded) => {
                        if out_tx.send(encoded).await.is_err() {
                            break;
                        }
                    }
                    Err(enc_err) => {
                        warn!("Failed to encode invalid UTF-8 IPC error: {enc_err}");
                    }
                }
                continue;
            }
        };

        let trimmed = line_str.trim();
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
                                        Ok(event) => match encode_line(&IpcServerMessage::event(event)) {
                                            Ok(encoded) => {
                                                if ev_tx.send(encoded).await.is_err() {
                                                    break;
                                                }
                                            }
                                            Err(enc_err) => {
                                                warn!("Failed to encode IPC event frame: {enc_err}");
                                            }
                                        },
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

                match encode_line(&server_msg) {
                    Ok(encoded) => {
                        if out_tx.send(encoded).await.is_err() {
                            break;
                        }
                    }
                    Err(enc_err) => {
                        warn!("Failed to encode IPC response frame: {enc_err}");
                        let fallback = IpcServerMessage::err(
                            "unknown",
                            IpcError::new("encode_error", enc_err.to_string()),
                        );
                        if let Ok(encoded_fb) = encode_line(&fallback) {
                            if out_tx.send(encoded_fb).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
            Err(parse_err) => {
                let msg = IpcServerMessage::err(
                    "unknown",
                    IpcError::new("invalid_request", parse_err.to_string()),
                );
                match encode_line(&msg) {
                    Ok(encoded) => {
                        if out_tx.send(encoded).await.is_err() {
                            break;
                        }
                    }
                    Err(enc_err) => {
                        warn!("Failed to encode invalid_request IPC error: {enc_err}");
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_line_bounded_enforces_limit_and_handles_normal_frames() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build runtime");
        rt.block_on(async {
            let data = b"hello\nworld";
            let mut cursor = BufReader::new(&data[..]);
            let mut buf = Vec::new();
            assert_eq!(
                read_line_bounded(&mut cursor, &mut buf, 16).await.unwrap(),
                ReadLineOutcome::Line
            );
            assert_eq!(buf, b"hello\n");
            assert_eq!(
                read_line_bounded(&mut cursor, &mut buf, 16).await.unwrap(),
                ReadLineOutcome::Line
            );
            assert_eq!(buf, b"world");
            assert_eq!(
                read_line_bounded(&mut cursor, &mut buf, 16).await.unwrap(),
                ReadLineOutcome::Eof
            );

            let oversized = vec![b'x'; 40];
            let mut over_cursor = BufReader::new(&oversized[..]);
            assert_eq!(
                read_line_bounded(&mut over_cursor, &mut buf, 16)
                    .await
                    .unwrap(),
                ReadLineOutcome::TooLarge
            );
            assert!(buf.is_empty());
        });
    }
}
