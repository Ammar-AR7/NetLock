use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use chrono::Utc;
use netlock_domain::DroppedPacketEvent;
use parking_lot::Mutex;

const MAX_DROPPED_EVENTS: usize = 250;

/// Thread-safe deduplicated ring buffer of dropped packet events.
#[derive(Clone, Default)]
pub struct DroppedPacketStore {
    inner: Arc<Mutex<DroppedPacketInner>>,
}

#[derive(Default)]
struct DroppedPacketInner {
    order: VecDeque<String>,
    by_key: HashMap<String, DroppedPacketEvent>,
}

impl DroppedPacketStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a dropped packet event, deduplicating by `(exe_path, remote_addr, remote_port, protocol, direction)`.
    pub fn record(
        &self,
        exe_path: String,
        app_name: String,
        remote_addr: String,
        remote_port: u16,
        protocol: String,
        direction: String,
        filter_id: u64,
        filter_name: Option<String>,
    ) -> DroppedPacketEvent {
        let now = Utc::now();
        let key = format!(
            "{}|{}|{}|{}|{}",
            exe_path.to_ascii_lowercase(),
            remote_addr,
            remote_port,
            protocol.to_ascii_uppercase(),
            direction.to_ascii_lowercase()
        );
        let mut st = self.inner.lock();
        if let Some(existing) = st.by_key.get_mut(&key) {
            existing.count = existing.count.saturating_add(1);
            existing.last_seen_at = now;
            if filter_id != 0 {
                existing.filter_id = filter_id;
            }
            if existing.filter_name.is_none() && filter_name.is_some() {
                existing.filter_name = filter_name;
            }
            let cloned = existing.clone();
            if let Some(pos) = st.order.iter().position(|k| k == &key) {
                st.order.remove(pos);
            }
            st.order.push_front(key);
            return cloned;
        }

        let evt = DroppedPacketEvent {
            key: key.clone(),
            first_seen_at: now,
            last_seen_at: now,
            count: 1,
            exe_path,
            app_name,
            remote_addr,
            remote_port,
            protocol: protocol.to_ascii_uppercase(),
            direction: direction.to_ascii_lowercase(),
            filter_id,
            filter_name,
        };
        st.order.push_front(key.clone());
        st.by_key.insert(key, evt.clone());
        while st.order.len() > MAX_DROPPED_EVENTS {
            if let Some(oldest) = st.order.pop_back() {
                st.by_key.remove(&oldest);
            }
        }
        evt
    }

    pub fn list(&self, exclude_inbound: bool, limit: usize) -> Vec<DroppedPacketEvent> {
        let cap = if limit == 0 { 100 } else { limit.min(MAX_DROPPED_EVENTS) };
        let st = self.inner.lock();
        let mut out = Vec::with_capacity(cap.min(st.order.len()));
        for key in &st.order {
            if let Some(ev) = st.by_key.get(key) {
                if exclude_inbound && ev.direction.eq_ignore_ascii_case("inbound") {
                    continue;
                }
                out.push(ev.clone());
                if out.len() >= cap {
                    break;
                }
            }
        }
        out
    }

    pub fn clear(&self) {
        let mut st = self.inner.lock();
        st.order.clear();
        st.by_key.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deduplicates_and_filters_inbound_events() {
        let store = DroppedPacketStore::new();
        store.record(
            r"C:\Apps\foo.exe".into(),
            "Foo".into(),
            "1.2.3.4".into(),
            443,
            "tcp".into(),
            "outbound".into(),
            42,
            Some("Block Foo".into()),
        );
        let second = store.record(
            r"c:\apps\foo.exe".into(),
            "Foo".into(),
            "1.2.3.4".into(),
            443,
            "TCP".into(),
            "outbound".into(),
            42,
            None,
        );
        assert_eq!(second.count, 2);

        store.record(
            r"C:\Apps\bar.exe".into(),
            "Bar".into(),
            "5.6.7.8".into(),
            80,
            "tcp".into(),
            "inbound".into(),
            99,
            None,
        );

        assert_eq!(store.list(false, 50).len(), 2);
        let out_only = store.list(true, 50);
        assert_eq!(out_only.len(), 1);
        assert_eq!(out_only[0].app_name, "Foo");

        store.clear();
        assert!(store.list(false, 50).is_empty());
    }
}
