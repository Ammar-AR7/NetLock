use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::Utc;
use parking_lot::Mutex;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

/// Maximum size of `service.log` before rotating to `service.log.1` (5 MiB).
const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;

struct LogFileState {
    path: PathBuf,
    file: Option<File>,
    len: u64,
    max_bytes: u64,
}

impl LogFileState {
    fn open(path: &Path, max_bytes: u64) -> Option<Self> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let existing_len = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        if existing_len >= max_bytes {
            rotate_files(path);
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .ok()?;
        let len = file.metadata().map(|m| m.len()).unwrap_or(0);
        Some(Self {
            path: path.to_path_buf(),
            file: Some(file),
            len,
            max_bytes,
        })
    }

    fn write_line(&mut self, bytes: &[u8]) {
        if self.len.saturating_add(bytes.len() as u64) > self.max_bytes && self.len > 0 {
            self.rotate();
        }
        if let Some(f) = self.file.as_mut() {
            if f.write_all(bytes).is_ok() {
                self.len = self.len.saturating_add(bytes.len() as u64);
            }
        }
    }

    fn rotate(&mut self) {
        if let Some(mut f) = self.file.take() {
            let _ = f.flush();
            // File handle is dropped here so Windows allows renaming `service.log`.
        }
        rotate_files(&self.path);
        if let Ok(reopened) = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.path)
        {
            self.len = 0;
            self.file = Some(reopened);
        } else if let Ok(fallback) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            self.len = fallback.metadata().map(|m| m.len()).unwrap_or(0);
            self.file = Some(fallback);
        }
    }
}

fn rotated_path(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.1", path.display()))
}

fn rotate_files(path: &Path) {
    let backup = rotated_path(path);
    let _ = std::fs::remove_file(&backup);
    let _ = std::fs::rename(path, &backup);
}

struct FileAndConsoleSubscriber {
    file: Option<Mutex<LogFileState>>,
    to_stderr: bool,
    next_id: AtomicU64,
}

impl FileAndConsoleSubscriber {
    fn new(log_path: Option<&Path>, to_stderr: bool) -> Self {
        Self::with_max_bytes(log_path, to_stderr, MAX_LOG_BYTES)
    }

    fn with_max_bytes(log_path: Option<&Path>, to_stderr: bool, max_bytes: u64) -> Self {
        let file = log_path
            .and_then(|p| LogFileState::open(p, max_bytes.max(1)))
            .map(Mutex::new);
        Self {
            file,
            to_stderr,
            next_id: AtomicU64::new(1),
        }
    }
}

struct MessageVisitor {
    msg: String,
    extras: Vec<String>,
}

impl MessageVisitor {
    fn new() -> Self {
        Self {
            msg: String::new(),
            extras: Vec::new(),
        }
    }
}

impl Visit for MessageVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.msg = format!("{value:?}");
        } else {
            self.extras.push(format!("{}={value:?}", field.name()));
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.msg = value.to_string();
        } else {
            self.extras.push(format!("{}={value}", field.name()));
        }
    }
}

impl Subscriber for FileAndConsoleSubscriber {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() <= tracing::Level::INFO
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(self.next_id.fetch_add(1, Ordering::Relaxed))
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}
    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let meta = event.metadata();
        let mut visitor = MessageVisitor::new();
        event.record(&mut visitor);

        let ts = Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ");
        let line = if visitor.extras.is_empty() {
            format!("[{ts}] {:5} {}: {}\n", meta.level(), meta.target(), visitor.msg)
        } else {
            format!(
                "[{ts}] {:5} {}: {} ({})\n",
                meta.level(),
                meta.target(),
                visitor.msg,
                visitor.extras.join(", ")
            )
        };

        if self.to_stderr {
            let _ = std::io::stderr().write_all(line.as_bytes());
        }
        if let Some(lock) = &self.file {
            lock.lock().write_line(line.as_bytes());
        }
    }

    fn enter(&self, _span: &Id) {}
    fn exit(&self, _span: &Id) {}
}

pub fn init_logging(log_path: Option<&Path>, to_stderr: bool) {
    let sub = FileAndConsoleSubscriber::new(log_path, to_stderr);
    let _ = tracing::subscriber::set_global_default(sub);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotates_log_file_when_exceeding_max_bytes() {
        let dir = std::env::temp_dir().join(format!(
            "netlock_log_rotate_{}_{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let log_path = dir.join("service.log");
        let backup_path = rotated_path(&log_path);

        let mut state = LogFileState::open(&log_path, 64).expect("open log");
        state.write_line(&[b'a'; 40]);
        assert!(!backup_path.exists());
        state.write_line(&[b'b'; 40]);
        assert!(backup_path.exists());
        let backup_len = std::fs::metadata(&backup_path).unwrap().len();
        let active_len = std::fs::metadata(&log_path).unwrap().len();
        assert_eq!(backup_len, 40);
        assert_eq!(active_len, 40);

        drop(state);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
