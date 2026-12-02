use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::Utc;
use parking_lot::Mutex;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

struct FileAndConsoleSubscriber {
    file: Option<Mutex<File>>,
    to_stderr: bool,
    next_id: AtomicU64,
}

impl FileAndConsoleSubscriber {
    fn new(log_path: Option<&Path>, to_stderr: bool) -> Self {
        let file = log_path.and_then(|p| {
            if let Some(parent) = p.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)
                .ok()
                .map(Mutex::new)
        });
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
            let mut f = lock.lock();
            let _ = f.write_all(line.as_bytes());
        }
    }

    fn enter(&self, _span: &Id) {}
    fn exit(&self, _span: &Id) {}
}

pub fn init_logging(log_path: Option<&Path>, to_stderr: bool) {
    let sub = FileAndConsoleSubscriber::new(log_path, to_stderr);
    let _ = tracing::subscriber::set_global_default(sub);
}
