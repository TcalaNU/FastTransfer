//! Thread-safe, strictly RAM-only bounded store for LAN & mobile text messages.
//!
//! FastTransfer v3 — by TcalaNU (https://github.com/TcalaNU)

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::RwLock;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

pub const MAX_TEXT_THREADS: usize = 64;
pub const MAX_MESSAGES_PER_THREAD: usize = 200;

const RATE_BURST_MAX: usize = 10;
const RATE_BURST_SECS: u64 = 5;
const RATE_MIN_MAX: usize = 60;
const RATE_MIN_SECS: u64 = 60;
const MAX_RATE_LIMIT_ENTRIES: usize = 256;
const MAX_BLOCKED_DEVICES: usize = 256;
const PREVIEW_MAX_CHARS: usize = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TextDeviceKind {
    Pc,
    Mobile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TextDirection {
    Incoming,
    Outgoing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessageRecord {
    pub id: String,
    pub device_id: String,
    pub direction: TextDirection,
    pub text: String,
    pub sent_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatThreadSummary {
    pub device_id: String,
    pub device_name: String,
    pub device_kind: TextDeviceKind,
    pub ip: String,
    pub unread_count: usize,
    pub blocked: bool,
    pub last_message_preview: Option<String>,
    pub last_activity_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TextChatSnapshot {
    pub selected_device_id: Option<String>,
    pub total_unread: usize,
    pub threads: Vec<ChatThreadSummary>,
    pub messages_by_device: HashMap<String, Vec<ChatMessageRecord>>,
}

#[derive(Debug)]
struct ThreadState {
    device_id: String,
    device_name: String,
    device_kind: TextDeviceKind,
    ip: String,
    unread_count: usize,
    messages: VecDeque<ChatMessageRecord>,
    last_activity_unix: u64,
    seq: u64,
}

#[derive(Debug, Default)]
struct InnerState {
    window_visible: bool,
    selected_device_id: Option<String>,
    next_seq: u64,
    threads: HashMap<String, ThreadState>,
    blocked_devices: HashSet<String>,
    rate_limits: HashMap<String, VecDeque<Instant>>,
}

pub struct TextChatStore {
    inner: RwLock<InnerState>,
}

impl Default for TextChatStore {
    fn default() -> Self {
        Self::new()
    }
}

impl TextChatStore {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(InnerState::default()),
        }
    }

    pub fn set_window_visible(&self, visible: bool) {
        let mut state = self.inner.write().unwrap_or_else(|e| e.into_inner());
        state.window_visible = visible;
    }

    pub fn is_window_visible(&self) -> bool {
        let state = self.inner.read().unwrap_or_else(|e| e.into_inner());
        state.window_visible
    }

    pub fn select_device(&self, device_id: Option<String>) -> TextChatSnapshot {
        let mut state = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(ref id) = device_id {
            if let Some(thread) = state.threads.get_mut(id) {
                thread.unread_count = 0;
            }
        }
        state.selected_device_id = device_id;
        build_snapshot(&state)
    }

    pub fn mark_thread_read(&self, device_id: &str) -> TextChatSnapshot {
        let mut state = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if let Some(thread) = state.threads.get_mut(device_id) {
            thread.unread_count = 0;
        }
        build_snapshot(&state)
    }

    pub fn set_blocked(&self, device_id: &str, blocked: bool) -> TextChatSnapshot {
        let mut state = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if blocked {
            if !state.blocked_devices.contains(device_id)
                && state.blocked_devices.len() >= MAX_BLOCKED_DEVICES
            {
                if let Some(evict_id) = state
                    .blocked_devices
                    .iter()
                    .find(|id| !state.threads.contains_key(*id))
                    .cloned()
                    .or_else(|| state.blocked_devices.iter().next().cloned())
                {
                    state.blocked_devices.remove(&evict_id);
                }
            }
            state.blocked_devices.insert(device_id.to_string());
            if let Some(thread) = state.threads.get_mut(device_id) {
                thread.unread_count = 0;
            }
        } else {
            state.blocked_devices.remove(device_id);
        }
        build_snapshot(&state)
    }

    pub fn is_blocked(&self, device_id: &str) -> bool {
        let state = self.inner.read().unwrap_or_else(|e| e.into_inner());
        state.blocked_devices.contains(device_id)
    }

    pub fn check_and_record_rate_limit(&self, device_id: &str) -> bool {
        self.check_and_record_rate_limit_at(device_id, Instant::now())
    }

    fn check_and_record_rate_limit_at(&self, device_id: &str, now: Instant) -> bool {
        let mut state = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let min_window = Duration::from_secs(RATE_MIN_SECS);
        let burst_window = Duration::from_secs(RATE_BURST_SECS);

        if !state.rate_limits.contains_key(device_id)
            && state.rate_limits.len() >= MAX_RATE_LIMIT_ENTRIES
        {
            state.rate_limits.retain(|_, q| {
                while let Some(&front) = q.front() {
                    if now.saturating_duration_since(front) >= min_window {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });

            if state.rate_limits.len() >= MAX_RATE_LIMIT_ENTRIES {
                if let Some(oldest_key) = state
                    .rate_limits
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied())
                    .map(|(k, _)| k.clone())
                {
                    state.rate_limits.remove(&oldest_key);
                }
            }
        }

        let queue = state
            .rate_limits
            .entry(device_id.to_string())
            .or_default();

        while let Some(&front) = queue.front() {
            if now.saturating_duration_since(front) >= min_window {
                queue.pop_front();
            } else {
                break;
            }
        }

        let burst_count = queue
            .iter()
            .filter(|&&ts| now.saturating_duration_since(ts) < burst_window)
            .count();

        if burst_count >= RATE_BURST_MAX || queue.len() >= RATE_MIN_MAX {
            return false;
        }

        queue.push_back(now);
        true
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append_incoming(
        &self,
        device_id: &str,
        device_name: &str,
        device_kind: TextDeviceKind,
        ip: &str,
        message_id: &str,
        text: String,
        sent_at_unix: u64,
    ) -> (TextChatSnapshot, ChatMessageRecord, bool) {
        let mut state = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let is_actively_viewed = state.window_visible
            && state.selected_device_id.as_deref() == Some(device_id);
        let incremented_unread = !is_actively_viewed;

        let record = ChatMessageRecord {
            id: message_id.to_string(),
            device_id: device_id.to_string(),
            direction: TextDirection::Incoming,
            text,
            sent_at_unix,
        };

        upsert_thread_and_push(
            &mut state,
            device_id,
            device_name,
            device_kind,
            ip,
            record.clone(),
            incremented_unread,
        );

        (build_snapshot(&state), record, incremented_unread)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append_outgoing(
        &self,
        device_id: &str,
        device_name: &str,
        device_kind: TextDeviceKind,
        ip: &str,
        message_id: &str,
        text: String,
        sent_at_unix: u64,
    ) -> TextChatSnapshot {
        let mut state = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let record = ChatMessageRecord {
            id: message_id.to_string(),
            device_id: device_id.to_string(),
            direction: TextDirection::Outgoing,
            text,
            sent_at_unix,
        };

        upsert_thread_and_push(
            &mut state,
            device_id,
            device_name,
            device_kind,
            ip,
            record,
            false,
        );

        build_snapshot(&state)
    }

    /// Removes a thread's message history and unread count from RAM while preserving block status.
    pub fn clear_thread(&self, device_id: &str) -> TextChatSnapshot {
        let mut state = self.inner.write().unwrap_or_else(|e| e.into_inner());
        state.threads.remove(device_id);
        build_snapshot(&state)
    }

    pub fn snapshot(&self) -> TextChatSnapshot {
        let state = self.inner.read().unwrap_or_else(|e| e.into_inner());
        build_snapshot(&state)
    }
}

fn upsert_thread_and_push(
    state: &mut InnerState,
    device_id: &str,
    device_name: &str,
    device_kind: TextDeviceKind,
    ip: &str,
    record: ChatMessageRecord,
    increment_unread: bool,
) {
    state.next_seq = state.next_seq.saturating_add(1);
    let seq = state.next_seq;
    let sent_at_unix = record.sent_at_unix;

    if !state.threads.contains_key(device_id) && state.threads.len() >= MAX_TEXT_THREADS {
        let selected = state.selected_device_id.as_deref();
        let evict_id = state
            .threads
            .values()
            .filter(|t| Some(t.device_id.as_str()) != selected)
            .min_by_key(|t| (t.last_activity_unix, t.seq))
            .or_else(|| {
                state
                    .threads
                    .values()
                    .min_by_key(|t| (t.last_activity_unix, t.seq))
            })
            .map(|t| t.device_id.clone());

        if let Some(id) = evict_id {
            state.threads.remove(&id);
        }
    }

    let thread = state
        .threads
        .entry(device_id.to_string())
        .or_insert_with(|| ThreadState {
            device_id: device_id.to_string(),
            device_name: device_name.to_string(),
            device_kind,
            ip: ip.to_string(),
            unread_count: 0,
            messages: VecDeque::with_capacity(16),
            last_activity_unix: sent_at_unix,
            seq,
        });

    if !device_name.is_empty() {
        thread.device_name = device_name.to_string();
    }
    thread.device_kind = device_kind;
    if !ip.is_empty() {
        thread.ip = ip.to_string();
    }
    if sent_at_unix >= thread.last_activity_unix {
        thread.last_activity_unix = sent_at_unix;
    }
    thread.seq = seq;

    if increment_unread {
        thread.unread_count = thread.unread_count.saturating_add(1);
    }

    while thread.messages.len() >= MAX_MESSAGES_PER_THREAD {
        thread.messages.pop_front();
    }
    thread.messages.push_back(record);
}

fn make_preview(text: &str) -> Option<String> {
    let normalized: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.is_empty() {
        return None;
    }
    let mut chars = normalized.chars();
    let head: String = chars.by_ref().take(PREVIEW_MAX_CHARS).collect();
    if chars.next().is_some() {
        let trimmed: String = head.chars().take(PREVIEW_MAX_CHARS.saturating_sub(1)).collect();
        Some(format!("{trimmed}…"))
    } else {
        Some(head)
    }
}

fn build_snapshot(state: &InnerState) -> TextChatSnapshot {
    let mut total_unread = 0usize;
    let mut thread_refs: Vec<&ThreadState> = state.threads.values().collect();
    thread_refs.sort_by(|a, b| {
        b.last_activity_unix
            .cmp(&a.last_activity_unix)
            .then_with(|| b.seq.cmp(&a.seq))
            .then_with(|| a.device_id.cmp(&b.device_id))
    });

    let mut threads = Vec::with_capacity(thread_refs.len());
    let mut messages_by_device = HashMap::with_capacity(thread_refs.len());

    for thread in thread_refs {
        total_unread = total_unread.saturating_add(thread.unread_count);
        let last_message_preview = thread
            .messages
            .back()
            .and_then(|msg| make_preview(&msg.text));

        threads.push(ChatThreadSummary {
            device_id: thread.device_id.clone(),
            device_name: thread.device_name.clone(),
            device_kind: thread.device_kind,
            ip: thread.ip.clone(),
            unread_count: thread.unread_count,
            blocked: state.blocked_devices.contains(&thread.device_id),
            last_message_preview,
            last_activity_unix: thread.last_activity_unix,
        });

        messages_by_device.insert(
            thread.device_id.clone(),
            thread.messages.iter().cloned().collect(),
        );
    }

    TextChatSnapshot {
        selected_device_id: state.selected_device_id.clone(),
        total_unread,
        threads,
        messages_by_device,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_message_ring_eviction() {
        let store = TextChatStore::new();
        for i in 0..(MAX_MESSAGES_PER_THREAD + 35) {
            store.append_outgoing(
                "peer-1",
                "Laptop A",
                TextDeviceKind::Pc,
                "192.168.1.10",
                &format!("msg-{i}"),
                format!("hello {i}"),
                1_700_000_000 + i as u64,
            );
        }

        let snap = store.snapshot();
        let msgs = snap.messages_by_device.get("peer-1").expect("thread exists");
        assert_eq!(msgs.len(), MAX_MESSAGES_PER_THREAD);
        assert_eq!(msgs.first().expect("first").id, "msg-35");
        assert_eq!(
            msgs.last().expect("last").id,
            format!("msg-{}", MAX_MESSAGES_PER_THREAD + 34)
        );
    }

    #[test]
    fn bounded_thread_eviction() {
        let store = TextChatStore::new();
        for i in 0..(MAX_TEXT_THREADS + 5) {
            let dev_id = format!("dev-{i:03}");
            store.append_incoming(
                &dev_id,
                &format!("Device {i}"),
                if i % 2 == 0 {
                    TextDeviceKind::Pc
                } else {
                    TextDeviceKind::Mobile
                },
                "192.168.1.20",
                &format!("m-{i}"),
                format!("text {i}"),
                1_700_000_000 + i as u64,
            );
        }

        let snap = store.snapshot();
        assert_eq!(snap.threads.len(), MAX_TEXT_THREADS);
        assert_eq!(snap.messages_by_device.len(), MAX_TEXT_THREADS);
        for evicted in 0..5 {
            assert!(!snap.messages_by_device.contains_key(&format!("dev-{evicted:03}")));
        }
        assert!(snap.messages_by_device.contains_key(&format!("dev-{:03}", MAX_TEXT_THREADS + 4)));
    }

    #[test]
    fn rate_limiter_enforces_burst_and_recovers() {
        let store = TextChatStore::new();
        let base = Instant::now();

        for i in 0..RATE_BURST_MAX {
            assert!(
                store.check_and_record_rate_limit_at("spammer", base),
                "message {i} within burst should pass"
            );
        }
        assert!(
            !store.check_and_record_rate_limit_at("spammer", base + Duration::from_secs(1)),
            "11th message inside 5s window should be rate-limited"
        );
        assert!(
            store.check_and_record_rate_limit_at("other-peer", base),
            "other peer has independent bucket"
        );

        let after_burst = base + Duration::from_secs(RATE_BURST_SECS);
        assert!(
            store.check_and_record_rate_limit_at("spammer", after_burst),
            "after 5s burst window expires, sending should succeed again"
        );
    }

    #[test]
    fn unread_tracking_and_select_device_clears_unread() {
        let store = TextChatStore::new();

        let (snap, rec, inc) = store.append_incoming(
            "peer-a",
            "Peer A",
            TextDeviceKind::Pc,
            "192.168.1.11",
            "m1",
            "ping 1".into(),
            100,
        );
        assert!(inc);
        assert_eq!(rec.direction, TextDirection::Incoming);
        assert_eq!(snap.total_unread, 1);

        // Selecting peer-a while window is hidden clears unread, but future messages still increment
        let snap = store.select_device(Some("peer-a".into()));
        assert_eq!(snap.total_unread, 0);

        let (snap, _, inc) = store.append_incoming(
            "peer-a",
            "Peer A",
            TextDeviceKind::Pc,
            "192.168.1.11",
            "m2",
            "ping 2".into(),
            101,
        );
        assert!(inc);
        assert_eq!(snap.total_unread, 1);

        // Window visible + peer-a selected => no unread increment
        store.set_window_visible(true);
        assert!(store.is_window_visible());
        let snap = store.select_device(Some("peer-a".into()));
        assert_eq!(snap.total_unread, 0);

        let (snap, _, inc) = store.append_incoming(
            "peer-a",
            "Peer A",
            TextDeviceKind::Pc,
            "192.168.1.11",
            "m3",
            "ping 3".into(),
            102,
        );
        assert!(!inc);
        assert_eq!(snap.total_unread, 0);

        // Incoming from different peer while peer-a is selected still increments unread
        let (snap, _, inc) = store.append_incoming(
            "mob-1",
            "Phone",
            TextDeviceKind::Mobile,
            "192.168.1.50",
            "m4",
            "hi from phone".into(),
            103,
        );
        assert!(inc);
        assert_eq!(snap.total_unread, 1);
    }

    #[test]
    fn blocked_check_and_clear_thread() {
        let store = TextChatStore::new();
        assert!(!store.is_blocked("mob-1"));

        store.append_incoming(
            "mob-1",
            "Phone",
            TextDeviceKind::Mobile,
            "192.168.1.50",
            "m1",
            "hello".into(),
            200,
        );

        let snap = store.set_blocked("mob-1", true);
        assert!(store.is_blocked("mob-1"));
        assert_eq!(snap.total_unread, 0);
        assert!(snap.threads[0].blocked);

        let snap = store.clear_thread("mob-1");
        assert!(snap.threads.is_empty());
        assert!(!snap.messages_by_device.contains_key("mob-1"));
        // Block status persists across clear_thread
        assert!(store.is_blocked("mob-1"));

        let _ = store.set_blocked("mob-1", false);
        assert!(!store.is_blocked("mob-1"));
    }
}
