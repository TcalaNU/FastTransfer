//! TCP/TLS 1.3 file streaming engine with 2-level BLAKE3 Block-Root verification and O(1) resume.
//!
//! FastTransfer v3 — by TcalaNU (https://github.com/TcalaNU)

mod fs_ops;
pub mod mobile;
mod receiver;
mod sender;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch, Mutex, Notify, RwLock, Semaphore};
use tokio_rustls::TlsStream;
use uuid::Uuid;

use crate::crypto::{bytes_to_hex, device_id_from_pubkey, DeviceIdentity};
use crate::discovery::PeerEntry;
use crate::protocol::{
    read_frame_bounded_pooled, sanitize_display_name, sanitize_text_message, write_frame,
    FileManifestEntry, Frame, ProtocolError, TextMessagePayload, BLOCK_SIZE, CHUNK_SIZE,
};
pub(super) use crate::protocol::ChunkBufferPool;
use crate::session_store::{SessionStore, StoredSession, DEFAULT_SESSION_TTL_SECS};

pub use fs_ops::{connect_tuned_tcp, create_tuned_tcp_listener, tune_tcp_stream};
pub(crate) use fs_ops::{is_windows_reparse_or_symlink_path, to_long_path};
use fs_ops::{collect_files_to_send, remove_file_with_retry};
use receiver::handle_incoming_connection;
use sender::run_sender_session;

pub const DEFAULT_TRANSFER_PORT: u16 = 45889;
const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_millis(150);
const RECONNECT_BACKOFF_SECS: [u64; 5] = [1, 2, 4, 8, 16];
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const CONTROL_WRITE_TIMEOUT: Duration = Duration::from_secs(8);
#[allow(dead_code)]
pub(super) const DATA_WRITE_TIMEOUT: Duration = Duration::from_secs(20);
const IDLE_READ_TIMEOUT: Duration = Duration::from_secs(30);
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);
const PENDING_OFFER_TIMEOUT: Duration = Duration::from_secs(90);
pub(super) const COMPLETED_SESSION_RETAIN_SECS: u64 = 90;
const SESSION_IDLE_REAPER_SECS: u64 = 1800;
const CANCEL_TOMBSTONE_TTL_SECS: u64 = 600;
const MAX_INGRESS_CONNECTIONS: usize = 32;
const MAX_INGRESS_PER_IP: usize = 8;
const MAX_CONCURRENT_OFFERS: usize = 16;
const MAX_CONCURRENT_RESUMES: usize = 16;
const MAX_CONCURRENT_TEXT: usize = 16;
const MAX_PENDING_OFFERS: usize = 16;
const MAX_PENDING_PER_IP: usize = 4;
const MAX_RECEIVE_SESSIONS: usize = 64;
const MAX_RECENTLY_COMPLETED: usize = 128;
const MAX_OFFER_FILES: usize = 10_000;
const METADATA_SAVE_MIN_FILE_BYTES: u64 = 4 * 1024 * 1024;
const LARGE_SYNC_THRESHOLD_BYTES: u64 = 16 * 1024 * 1024;
const PREEMPT_MIN_INTERVAL: Duration = Duration::from_millis(300);

type TlsReadHalf = ReadHalf<TlsStream<TcpStream>>;
type TlsWriteHalf = WriteHalf<TlsStream<TcpStream>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransferDirection {
    Send,
    Receive,
}

impl TransferDirection {
    pub fn as_str(&self) -> &'static str {
        match self {
            TransferDirection::Send => "send",
            TransferDirection::Receive => "receive",
        }
    }

    pub fn from_opt(dir: Option<&str>) -> Option<Self> {
        match dir {
            Some("send") => Some(TransferDirection::Send),
            Some("receive") => Some(TransferDirection::Receive),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TransferStatus {
    Pending,
    Transferring,
    Paused,
    Reconnecting,
    Completed,
    Cancelled,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferProgressEvent {
    pub session_id: String,
    pub direction: String,
    pub peer_name: String,
    pub current_file: String,
    pub file_index: u32,
    pub total_files: u32,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub percent: f64,
    pub speed_mbps: f64,
    pub eta_secs: Option<u64>,
    pub status: TransferStatus,
    #[serde(default)]
    pub paused_by: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncomingTransferRequestEvent {
    pub session_id: String,
    pub sender_id: String,
    pub sender_name: String,
    pub sender_ip: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub files: Vec<FileManifestEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferCompletedEvent {
    pub session_id: String,
    pub direction: String,
    pub peer_name: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub save_dir: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferErrorEvent {
    pub session_id: String,
    pub direction: String,
    pub message: String,
    #[serde(default)]
    pub is_rejection: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncomingTextEvent {
    pub message_id: String,
    pub sender_id: String,
    pub sender_name: String,
    pub sender_ip: String,
    pub text: String,
    pub sent_at_unix: u64,
}

pub trait TransferEventSink: Send + Sync + 'static {
    fn on_incoming_request(&self, event: IncomingTransferRequestEvent);
    fn on_incoming_closed(&self, _session_id: &str) {}
    fn on_warning(&self, _message: &str) {}
    fn on_progress(&self, event: TransferProgressEvent);
    fn on_completed(&self, event: TransferCompletedEvent);
    fn on_error(&self, event: TransferErrorEvent);
    fn on_text_received(&self, _event: IncomingTextEvent) {}
    fn is_text_peer_blocked(&self, _peer_id: &str) -> bool {
        false
    }
    fn check_and_record_text_rate(&self, _peer_id: &str) -> bool {
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlState {
    Running,
    Paused,
    Cancelled,
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

async fn write_frame_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &Frame,
) -> Result<(), ProtocolError> {
    match tokio::time::timeout(CONTROL_WRITE_TIMEOUT, write_frame(writer, frame)).await {
        Ok(res) => res,
        Err(_) => Err(ProtocolError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "control frame write timed out",
        ))),
    }
}

fn spawn_frame_reader(
    read_half: TlsReadHalf,
    capacity: usize,
    max_chunk_size: usize,
    allow_offer: bool,
) -> (
    mpsc::Receiver<Result<Frame, ProtocolError>>,
    tokio::task::JoinHandle<()>,
) {
    spawn_frame_reader_pooled(read_half, capacity, max_chunk_size, allow_offer, None)
}

pub(super) fn spawn_frame_reader_pooled(
    mut read_half: TlsReadHalf,
    capacity: usize,
    max_chunk_size: usize,
    allow_offer: bool,
    pool: Option<ChunkBufferPool>,
) -> (
    mpsc::Receiver<Result<Frame, ProtocolError>>,
    tokio::task::JoinHandle<()>,
) {
    let (tx, rx) = mpsc::channel(capacity);
    let handle = tokio::spawn(async move {
        loop {
            let res = read_frame_bounded_pooled(
                &mut read_half,
                max_chunk_size,
                allow_offer,
                pool.as_ref(),
            )
            .await;
            let is_err = res.is_err();
            if tx.send(res).await.is_err() || is_err {
                break;
            }
        }
    });
    (rx, handle)
}

struct SessionControl {
    tx: watch::Sender<ControlState>,
    resume_notify: Arc<Notify>,
}

struct ReceiveSessionMeta {
    session_id: String,
    peer_pubkey: [u8; 32],
    sender_name: String,
    resume_token_hash: [u8; 32],
    save_dir: PathBuf,
    negotiated_chunk_size: usize,
    files_order: Vec<FileManifestEntry>,
    files_map: Arc<HashMap<u32, FileManifestEntry>>,
    total_bytes: u64,
    should_persist: bool,
    completed_files: HashMap<u32, [u8; 32]>,
    completed_bytes: u64,
    file_block_hashes: HashMap<u32, Vec<[u8; 32]>>,
    last_file_name: String,
    last_file_index: u32,
    active_part_path: Option<PathBuf>,
    last_preempt_at: Option<Instant>,
    session_lock: Arc<Mutex<()>>,
    gen_tx: watch::Sender<u64>,
    sink: Arc<dyn TransferEventSink>,
    created_at_unix: u64,
    last_activity: Instant,
    completion_emitted: bool,
}

impl ReceiveSessionMeta {
    fn should_persist(&self) -> bool {
        self.should_persist
    }

    fn to_stored_session(&self) -> StoredSession {
        StoredSession {
            session_id: self.session_id.clone(),
            peer_pubkey_hex: bytes_to_hex(&self.peer_pubkey),
            sender_name: self.sender_name.clone(),
            resume_token_hash_hex: bytes_to_hex(&self.resume_token_hash),
            save_dir: self.save_dir.clone(),
            negotiated_chunk_size: self.negotiated_chunk_size as u32,
            block_size: BLOCK_SIZE as u32,
            files: self.files_order.clone(),
            completed_files: self.completed_files.clone(),
            completed_bytes: self.completed_bytes,
            file_block_hashes: self.file_block_hashes.clone(),
            created_at_unix: self.created_at_unix,
            updated_at_unix: now_unix_secs(),
        }
    }
}

pub(super) struct RecentlyCompletedSession {
    pub peer_pubkey: [u8; 32],
    pub resume_token_hash: [u8; 32],
    pub completed_files: HashMap<u32, (u64, [u8; 32])>,
    pub completed_at: Instant,
}

struct ProgressTracker {
    session_id: String,
    direction: String,
    peer_name: String,
    total_files: u32,
    total_bytes: u64,
    last_emit: Instant,
    window_start: Instant,
    window_bytes: u64,
    smoothed_bps: f64,
}

impl ProgressTracker {
    fn new(
        session_id: &str,
        direction: &str,
        peer_name: &str,
        total_files: u32,
        total_bytes: u64,
    ) -> Self {
        let now = Instant::now();
        Self {
            session_id: session_id.to_string(),
            direction: direction.to_string(),
            peer_name: peer_name.to_string(),
            total_files,
            total_bytes,
            last_emit: now,
            window_start: now,
            window_bytes: 0,
            smoothed_bps: 0.0,
        }
    }

    fn record_bytes(&mut self, bytes: u64) {
        self.window_bytes = self.window_bytes.saturating_add(bytes);
    }

    fn reset_speed_window(&mut self) {
        self.window_start = Instant::now();
        self.window_bytes = 0;
        self.smoothed_bps = 0.0;
    }

    fn update_speed(&mut self, now: Instant) {
        let dt = now.duration_since(self.window_start).as_secs_f64();
        if dt >= 0.05 {
            let inst_bps = self.window_bytes as f64 / dt;
            if self.smoothed_bps <= 0.0 {
                self.smoothed_bps = inst_bps;
            } else {
                self.smoothed_bps = 0.35 * inst_bps + 0.65 * self.smoothed_bps;
            }
            self.window_start = now;
            self.window_bytes = 0;
        }
    }

    fn build_event(
        &mut self,
        current_file: &str,
        file_index: u32,
        bytes_transferred: u64,
        status: TransferStatus,
    ) -> TransferProgressEvent {
        let now = Instant::now();
        let clamped_bytes = bytes_transferred.min(self.total_bytes);

        let (speed_mbps, eta_secs) = match status {
            TransferStatus::Transferring => {
                self.update_speed(now);
                let speed_mbps = (self.smoothed_bps / 1_048_576.0).max(0.0);
                let remaining = self.total_bytes.saturating_sub(clamped_bytes);
                let eta = if self.smoothed_bps > 1.0 {
                    Some((remaining as f64 / self.smoothed_bps).ceil() as u64)
                } else {
                    None
                };
                (speed_mbps, eta)
            }
            TransferStatus::Completed => {
                self.update_speed(now);
                let speed_mbps = (self.smoothed_bps / 1_048_576.0).max(0.0);
                (speed_mbps, Some(0))
            }
            _ => (0.0, None),
        };

        let percent = if self.total_bytes == 0 {
            if status == TransferStatus::Completed {
                100.0
            } else {
                0.0
            }
        } else if status == TransferStatus::Completed {
            100.0
        } else {
            ((clamped_bytes as f64 / self.total_bytes as f64) * 100.0).clamp(0.0, 100.0)
        };

        self.last_emit = now;

        TransferProgressEvent {
            session_id: self.session_id.clone(),
            direction: self.direction.clone(),
            peer_name: self.peer_name.clone(),
            current_file: current_file.to_string(),
            file_index,
            total_files: self.total_files,
            bytes_transferred: clamped_bytes,
            total_bytes: self.total_bytes,
            percent,
            speed_mbps,
            eta_secs,
            status,
            paused_by: None,
        }
    }

    fn maybe_emit(
        &mut self,
        sink: &Arc<dyn TransferEventSink>,
        current_file: &str,
        file_index: u32,
        bytes_transferred: u64,
        status: TransferStatus,
    ) {
        if self.last_emit.elapsed() >= PROGRESS_EMIT_INTERVAL {
            let evt = self.build_event(current_file, file_index, bytes_transferred, status);
            sink.on_progress(evt);
        }
    }

    fn emit_forced(
        &mut self,
        sink: &Arc<dyn TransferEventSink>,
        current_file: &str,
        file_index: u32,
        bytes_transferred: u64,
        status: TransferStatus,
    ) {
        let evt = self.build_event(current_file, file_index, bytes_transferred, status);
        sink.on_progress(evt);
    }

    fn emit_forced_with_pause(
        &mut self,
        sink: &Arc<dyn TransferEventSink>,
        current_file: &str,
        file_index: u32,
        bytes_transferred: u64,
        status: TransferStatus,
        paused_by: Option<&str>,
    ) {
        let mut evt = self.build_event(current_file, file_index, bytes_transferred, status);
        evt.paused_by = paused_by.map(ToString::to_string);
        sink.on_progress(evt);
    }
}

struct PendingOfferSlot {
    tx: oneshot::Sender<bool>,
    event: IncomingTransferRequestEvent,
    peer_ip: IpAddr,
}

pub(super) struct IpIngressPermit {
    manager: Arc<TransferManager>,
    ip: IpAddr,
}

impl Drop for IpIngressPermit {
    fn drop(&mut self) {
        let mut guard = self
            .manager
            .per_ip_ingress
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(count) = guard.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.remove(&self.ip);
            }
        }
    }
}

pub(super) struct ActiveTaskGuard {
    active_tasks: Arc<AtomicUsize>,
    idle_notify: Arc<Notify>,
}

impl ActiveTaskGuard {
    pub(super) fn new(active_tasks: Arc<AtomicUsize>, idle_notify: Arc<Notify>) -> Self {
        active_tasks.fetch_add(1, Ordering::SeqCst);
        Self {
            active_tasks,
            idle_notify,
        }
    }
}

impl Drop for ActiveTaskGuard {
    fn drop(&mut self) {
        self.active_tasks.fetch_sub(1, Ordering::SeqCst);
        self.idle_notify.notify_waiters();
    }
}

pub struct TransferManager {
    receive_dir: RwLock<PathBuf>,
    auto_accept: RwLock<bool>,
    identity: DeviceIdentity,
    tls_acceptor: tokio_rustls::TlsAcceptor,
    session_store: Arc<SessionStore>,
    pending_offers: RwLock<HashMap<String, PendingOfferSlot>>,
    controls: RwLock<HashMap<(String, TransferDirection), SessionControl>>,
    receive_sessions: RwLock<HashMap<String, Arc<Mutex<ReceiveSessionMeta>>>>,
    recently_completed: RwLock<HashMap<String, RecentlyCompletedSession>>,
    cancelled_sessions: RwLock<HashMap<String, Instant>>,
    per_ip_ingress: std::sync::Mutex<HashMap<IpAddr, usize>>,
    active_tasks: Arc<AtomicUsize>,
    idle_notify: Arc<Notify>,
    ingress_semaphore: Arc<Semaphore>,
    offer_semaphore: Arc<Semaphore>,
    resume_semaphore: Arc<Semaphore>,
    pub(super) text_semaphore: Arc<Semaphore>,
}

impl TransferManager {
    pub fn new(
        receive_dir: PathBuf,
        auto_accept: bool,
        identity: DeviceIdentity,
        session_store: Arc<SessionStore>,
    ) -> Result<Self, String> {
        let tls_acceptor = identity.build_tls_acceptor()?;
        session_store.prune_expired(DEFAULT_SESSION_TTL_SECS);
        Ok(Self {
            receive_dir: RwLock::new(receive_dir),
            auto_accept: RwLock::new(auto_accept),
            identity,
            tls_acceptor,
            session_store,
            pending_offers: RwLock::new(HashMap::new()),
            controls: RwLock::new(HashMap::new()),
            receive_sessions: RwLock::new(HashMap::new()),
            recently_completed: RwLock::new(HashMap::new()),
            cancelled_sessions: RwLock::new(HashMap::new()),
            per_ip_ingress: std::sync::Mutex::new(HashMap::new()),
            active_tasks: Arc::new(AtomicUsize::new(0)),
            idle_notify: Arc::new(Notify::new()),
            ingress_semaphore: Arc::new(Semaphore::new(MAX_INGRESS_CONNECTIONS)),
            offer_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_OFFERS)),
            resume_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_RESUMES)),
            text_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_TEXT)),
        })
    }

    pub(super) fn try_acquire_ip_ingress(self: &Arc<Self>, ip: IpAddr) -> Option<IpIngressPermit> {
        let mut guard = self
            .per_ip_ingress
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let count = guard.entry(ip).or_insert(0);
        if *count >= MAX_INGRESS_PER_IP {
            if *count == 0 {
                guard.remove(&ip);
            }
            return None;
        }
        *count += 1;
        drop(guard);
        Some(IpIngressPermit {
            manager: Arc::clone(self),
            ip,
        })
    }

    pub(super) fn acquire_active_task(&self) -> ActiveTaskGuard {
        ActiveTaskGuard::new(
            Arc::clone(&self.active_tasks),
            Arc::clone(&self.idle_notify),
        )
    }

    pub async fn set_receive_dir(&self, dir: PathBuf) {
        let mut guard = self.receive_dir.write().await;
        *guard = dir;
    }

    pub async fn get_receive_dir(&self) -> PathBuf {
        self.receive_dir.read().await.clone()
    }

    pub async fn set_auto_accept(&self, enabled: bool) {
        let mut guard = self.auto_accept.write().await;
        *guard = enabled;
    }

    pub async fn get_auto_accept(&self) -> bool {
        *self.auto_accept.read().await
    }

    pub async fn get_pending_requests(&self) -> Vec<IncomingTransferRequestEvent> {
        self.pending_offers
            .read()
            .await
            .values()
            .map(|slot| slot.event.clone())
            .collect()
    }

    pub async fn pending_offer_count(&self) -> usize {
        self.pending_offers.read().await.len()
    }

    pub fn try_has_pending_offers(&self) -> bool {
        self.pending_offers
            .try_read()
            .map(|g| !g.is_empty())
            .unwrap_or(false)
    }

    pub async fn cancel_all_for_shutdown(&self) {
        let pending_ids: Vec<String> = self.pending_offers.read().await.keys().cloned().collect();
        for sid in pending_ids {
            let _ = self.reject_transfer(&sid).await;
        }
        let active_keys: Vec<(String, TransferDirection)> =
            self.controls.read().await.keys().cloned().collect();
        for (sid, dir) in active_keys {
            let _ = self.cancel_transfer_directed(&sid, Some(dir.as_str())).await;
        }

        if self.active_tasks.load(Ordering::SeqCst) > 0 {
            let deadline = tokio::time::Instant::now() + Duration::from_millis(1500);
            while self.active_tasks.load(Ordering::SeqCst) > 0 {
                let notified = self.idle_notify.notified();
                if self.active_tasks.load(Ordering::SeqCst) == 0 {
                    break;
                }
                if tokio::time::timeout_at(deadline, notified).await.is_err() {
                    break;
                }
            }
        }
    }

    pub async fn start_listener(
        self: &Arc<Self>,
        sink: Arc<dyn TransferEventSink>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<u16, String> {
        let primary_addr = SocketAddr::from(([0, 0, 0, 0], DEFAULT_TRANSFER_PORT));
        let listener = match create_tuned_tcp_listener(primary_addr) {
            Ok(l) => l,
            Err(_) => {
                let fallback_addr = SocketAddr::from(([0, 0, 0, 0], 0));
                create_tuned_tcp_listener(fallback_addr)
                    .map_err(|e| format!("Failed to bind TCP listener: {e}"))?
            }
        };

        let port = listener
            .local_addr()
            .map_err(|e| format!("Failed to get listener address: {e}"))?
            .port();

        let mgr_reaper = Arc::clone(self);
        let mut reaper_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        mgr_reaper.prune_stale_state().await;
                    }
                    res = reaper_shutdown.changed() => {
                        if res.is_err() || *reaper_shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        let manager = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, peer_addr)) => {
                                let Some(ip_permit) = manager.try_acquire_ip_ingress(peer_addr.ip())
                                else {
                                    drop(stream);
                                    continue;
                                };
                                let Ok(permit) = Arc::clone(&manager.ingress_semaphore).try_acquire_owned()
                                else {
                                    drop(ip_permit);
                                    drop(stream);
                                    continue;
                                };
                                tune_tcp_stream(&stream);
                                let mgr = Arc::clone(&manager);
                                let sink_clone = Arc::clone(&sink);
                                let active_guard = manager.acquire_active_task();
                                tokio::spawn(async move {
                                    let _ip_permit = ip_permit;
                                    let _active_guard = active_guard;
                                    handle_incoming_connection(mgr, stream, peer_addr, permit, sink_clone).await;
                                });
                            }
                            Err(e) => {
                                eprintln!("[transfer] Listener accept error: {e}");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        Ok(port)
    }

    async fn prune_stale_state(&self) {
        let now = Instant::now();
        {
            let mut cancelled = self.cancelled_sessions.write().await;
            cancelled.retain(|_, ts| now.duration_since(*ts).as_secs() < CANCEL_TOMBSTONE_TTL_SECS);
        }
        {
            let mut recent = self.recently_completed.write().await;
            recent.retain(|_, entry| {
                now.duration_since(entry.completed_at).as_secs() < COMPLETED_SESSION_RETAIN_SECS
            });
        }

        let candidate_ids: Vec<String> = {
            let sessions = self.receive_sessions.read().await;
            let mut candidates = Vec::new();
            for (sid, meta_arc) in sessions.iter() {
                if let Ok(meta) = meta_arc.try_lock() {
                    if meta.last_activity.elapsed().as_secs() >= SESSION_IDLE_REAPER_SECS
                        && meta.session_lock.try_lock().is_ok()
                    {
                        candidates.push(sid.clone());
                    }
                }
            }
            candidates
        };

        for sid in candidate_ids {
            let removed = {
                let mut sessions = self.receive_sessions.write().await;
                let should_remove = match sessions.get(&sid) {
                    Some(meta_arc) => match meta_arc.try_lock() {
                        Ok(meta) => {
                            meta.last_activity.elapsed().as_secs() >= SESSION_IDLE_REAPER_SECS
                                && meta.session_lock.try_lock().is_ok()
                        }
                        Err(_) => false,
                    },
                    None => false,
                };
                if should_remove {
                    sessions.remove(&sid)
                } else {
                    None
                }
            };
            if let Some(meta_arc) = removed {
                let maybe_part = {
                    let mut meta = meta_arc.lock().await;
                    meta.active_part_path.take()
                };
                if let Some(p) = maybe_part {
                    remove_file_with_retry(&p).await;
                }
                self.controls
                    .write()
                    .await
                    .remove(&(sid.clone(), TransferDirection::Receive));
                self.session_store.delete_async(&sid).await;
            }
        }

        self.session_store
            .prune_expired_async(DEFAULT_SESSION_TTL_SECS)
            .await;
    }

    async fn mark_session_cancelled(&self, session_id: &str) {
        self.cancelled_sessions
            .write()
            .await
            .insert(session_id.to_string(), Instant::now());
    }

    async fn is_session_cancelled(&self, session_id: &str) -> bool {
        let cancelled = self.cancelled_sessions.read().await;
        cancelled
            .get(session_id)
            .is_some_and(|ts| ts.elapsed().as_secs() < CANCEL_TOMBSTONE_TTL_SECS)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn start_send(
        self: &Arc<Self>,
        local_id: String,
        local_name: String,
        local_ip: String,
        local_port: u16,
        peer_id: String,
        target_ip: String,
        target_port: u16,
        expected_pubkey: [u8; 32],
        peer_name: String,
        paths: Vec<String>,
        peers: Arc<RwLock<HashMap<String, PeerEntry>>>,
        sink: Arc<dyn TransferEventSink>,
    ) -> Result<String, String> {
        if peer_id == local_id || (target_ip == local_ip && target_port == local_port) {
            return Err("Cannot transfer files to this same FastTransfer instance".to_string());
        }
        if device_id_from_pubkey(&expected_pubkey) != peer_id {
            return Err("Peer public key does not match peer device ID".to_string());
        }

        let ip: IpAddr = target_ip
            .parse()
            .map_err(|e| format!("Invalid target IP '{target_ip}': {e}"))?;
        if target_port == 0 {
            return Err("Invalid target port 0".to_string());
        }
        let target_addr = SocketAddr::new(ip, target_port);

        let payload = tokio::task::spawn_blocking(move || collect_files_to_send(&paths))
            .await
            .map_err(|e| format!("Failed to scan files: {e}"))??;

        let files = payload.files;
        let empty_dirs = payload.empty_dirs;
        let total_bytes = payload.total_bytes;
        if payload.skipped_count > 0 {
            sink.on_warning(&format!(
                "{} file/folder dilewati karena izin akses ditolak (PermissionDenied).",
                payload.skipped_count
            ));
        }

        let session_id = Uuid::new_v4().to_string();
        let (ctrl_tx, ctrl_rx) = watch::channel(ControlState::Running);
        let resume_notify = Arc::new(Notify::new());

        {
            let mut controls = self.controls.write().await;
            controls.insert(
                (session_id.clone(), TransferDirection::Send),
                SessionControl {
                    tx: ctrl_tx.clone(),
                    resume_notify: Arc::clone(&resume_notify),
                },
            );
        }

        let manager = Arc::clone(self);
        let sid_clone = session_id.clone();
        tokio::spawn(async move {
            let _active_guard = manager.acquire_active_task();
            run_sender_session(
                manager,
                sid_clone,
                local_id,
                local_name,
                local_ip,
                peer_id,
                peers,
                target_addr,
                expected_pubkey,
                peer_name,
                files,
                empty_dirs,
                total_bytes,
                ctrl_tx,
                ctrl_rx,
                resume_notify,
                sink,
            )
            .await;
        });

        Ok(session_id)
    }

    pub async fn accept_transfer(&self, session_id: &str) -> Result<(), String> {
        let slot = {
            let mut pending = self.pending_offers.write().await;
            pending.remove(session_id)
        };
        match slot {
            Some(s) => s
                .tx
                .send(true)
                .map_err(|_| "Transfer offer is no longer waiting for response".to_string()),
            None => Err(format!("No pending transfer offer for session '{session_id}'")),
        }
    }

    pub async fn reject_transfer(&self, session_id: &str) -> Result<(), String> {
        let slot = {
            let mut pending = self.pending_offers.write().await;
            pending.remove(session_id)
        };
        match slot {
            Some(s) => s
                .tx
                .send(false)
                .map_err(|_| "Transfer offer is no longer waiting for response".to_string()),
            None => Err(format!("No pending transfer offer for session '{session_id}'")),
        }
    }

    fn resolve_control_keys(
        controls: &HashMap<(String, TransferDirection), SessionControl>,
        session_id: &str,
        dir: Option<TransferDirection>,
    ) -> Vec<(String, TransferDirection)> {
        match dir {
            Some(d) => {
                let k = (session_id.to_string(), d);
                if controls.contains_key(&k) {
                    vec![k]
                } else {
                    Vec::new()
                }
            }
            None => [TransferDirection::Send, TransferDirection::Receive]
                .into_iter()
                .map(|d| (session_id.to_string(), d))
                .filter(|k| controls.contains_key(k))
                .collect(),
        }
    }

    pub async fn pause_transfer_directed(
        &self,
        session_id: &str,
        direction: Option<&str>,
    ) -> Result<(), String> {
        let dir = TransferDirection::from_opt(direction);
        let paused_dir = {
            let controls = self.controls.read().await;
            let keys = Self::resolve_control_keys(&controls, session_id, dir);
            let Some(key) = keys.first() else {
                return Err(format!("No active transfer session '{session_id}'"));
            };
            let ctrl = &controls[key];
            if *ctrl.tx.borrow() == ControlState::Cancelled {
                return Err("Transfer has already been cancelled".to_string());
            }
            ctrl.tx
                .send(ControlState::Paused)
                .map_err(|_| "Transfer session channel closed".to_string())?;
            key.1
        };

        if dir != Some(TransferDirection::Send) && paused_dir == TransferDirection::Receive {
            let maybe_meta = {
                let sessions = self.receive_sessions.read().await;
                sessions.get(session_id).cloned()
            };
            if let Some(meta_arc) = maybe_meta {
                let session_lock = {
                    let meta = meta_arc.lock().await;
                    Arc::clone(&meta.session_lock)
                };
                if let Ok(_guard) = session_lock.try_lock_owned() {
                    let snap = {
                        let meta = meta_arc.lock().await;
                        if meta.completion_emitted {
                            None
                        } else {
                            Some((
                                Arc::clone(&meta.sink),
                                meta.sender_name.clone(),
                                meta.files_order.len() as u32,
                                meta.total_bytes,
                                meta.completed_bytes,
                                meta.last_file_name.clone(),
                                meta.last_file_index,
                            ))
                        }
                    };
                    if let Some((
                        sink,
                        sender_name,
                        total_files,
                        total_bytes,
                        completed_bytes,
                        last_file_name,
                        last_file_index,
                    )) = snap
                    {
                        let mut tracker = ProgressTracker::new(
                            session_id,
                            "receive",
                            &sender_name,
                            total_files,
                            total_bytes,
                        );
                        tracker.emit_forced_with_pause(
                            &sink,
                            &last_file_name,
                            last_file_index,
                            completed_bytes,
                            TransferStatus::Paused,
                            Some("local"),
                        );
                    }
                }
            }
        }

        Ok(())
    }

    pub async fn resume_transfer_directed(
        &self,
        session_id: &str,
        direction: Option<&str>,
    ) -> Result<(), String> {
        let dir = TransferDirection::from_opt(direction);
        let controls = self.controls.read().await;
        let keys = Self::resolve_control_keys(&controls, session_id, dir);
        let Some(key) = keys.first() else {
            return Err(format!("No active transfer session '{session_id}'"));
        };
        let ctrl = &controls[key];
        if *ctrl.tx.borrow() == ControlState::Cancelled {
            return Err("Transfer has already been cancelled".to_string());
        }
        ctrl.tx
            .send(ControlState::Running)
            .map_err(|_| "Transfer session channel closed".to_string())?;
        ctrl.resume_notify.notify_one();
        Ok(())
    }

    pub async fn cancel_transfer_directed(
        &self,
        session_id: &str,
        direction: Option<&str>,
    ) -> Result<(), String> {
        let dir = TransferDirection::from_opt(direction);
        let mut found = false;

        if dir != Some(TransferDirection::Send) {
            if let Some(slot) = self.pending_offers.write().await.remove(session_id) {
                let _ = slot.tx.send(false);
                found = true;
            }
            self.mark_session_cancelled(session_id).await;
        }

        {
            let controls = self.controls.read().await;
            let keys = Self::resolve_control_keys(&controls, session_id, dir);
            for k in keys {
                if let Some(ctrl) = controls.get(&k) {
                    let _ = ctrl.tx.send(ControlState::Cancelled);
                    ctrl.resume_notify.notify_waiters();
                    found = true;
                }
            }
        }

        if dir != Some(TransferDirection::Send) {
            let maybe_meta = {
                let sessions = self.receive_sessions.read().await;
                sessions.get(session_id).cloned()
            };
            if let Some(meta_arc) = maybe_meta {
                found = true;
                let session_lock = {
                    let meta = meta_arc.lock().await;
                    Arc::clone(&meta.session_lock)
                };
                if let Ok(_guard) = session_lock.try_lock_owned() {
                    let (
                        part_path,
                        sink,
                        sender_name,
                        total_files,
                        total_bytes,
                        completed_bytes,
                        completion_emitted,
                    ) = {
                        let mut meta = meta_arc.lock().await;
                        (
                            meta.active_part_path.take(),
                            Arc::clone(&meta.sink),
                            meta.sender_name.clone(),
                            meta.files_order.len() as u32,
                            meta.total_bytes,
                            meta.completed_bytes,
                            meta.completion_emitted,
                        )
                    };
                    if let Some(p) = part_path {
                        remove_file_with_retry(&p).await;
                    }
                    self.cleanup_receive_session(session_id).await;

                    if !completion_emitted {
                        let mut tracker = ProgressTracker::new(
                            session_id,
                            "receive",
                            &sender_name,
                            total_files,
                            total_bytes,
                        );
                        tracker.emit_forced(&sink, "", 0, completed_bytes, TransferStatus::Cancelled);
                    }
                }
            }
        }

        if found {
            Ok(())
        } else {
            Err(format!("No active transfer session '{session_id}'"))
        }
    }

    async fn try_register_control(
        &self,
        session_id: &str,
        dir: TransferDirection,
    ) -> Option<(watch::Sender<ControlState>, watch::Receiver<ControlState>)> {
        let mut controls = self.controls.write().await;
        use std::collections::hash_map::Entry;
        match controls.entry((session_id.to_string(), dir)) {
            Entry::Occupied(_) => None,
            Entry::Vacant(v) => {
                let (tx, rx) = watch::channel(ControlState::Running);
                v.insert(SessionControl {
                    tx: tx.clone(),
                    resume_notify: Arc::new(Notify::new()),
                });
                Some((tx, rx))
            }
        }
    }

    async fn subscribe_control(
        &self,
        session_id: &str,
        dir: TransferDirection,
    ) -> watch::Receiver<ControlState> {
        let mut controls = self.controls.write().await;
        controls
            .entry((session_id.to_string(), dir))
            .or_insert_with(|| {
                let (tx, _rx) = watch::channel(ControlState::Running);
                SessionControl {
                    tx,
                    resume_notify: Arc::new(Notify::new()),
                }
            })
            .tx
            .subscribe()
    }

    async fn cleanup_control(&self, session_id: &str, dir: TransferDirection) {
        self.controls
            .write()
            .await
            .remove(&(session_id.to_string(), dir));
    }

    pub(super) async fn mark_receive_session_completed(
        &self,
        session_id: &str,
        recent: RecentlyCompletedSession,
    ) {
        self.receive_sessions.write().await.remove(session_id);
        self.controls
            .write()
            .await
            .remove(&(session_id.to_string(), TransferDirection::Receive));
        self.session_store.delete_async(session_id).await;

        let mut map = self.recently_completed.write().await;
        if map.len() >= MAX_RECENTLY_COMPLETED && !map.contains_key(session_id) {
            let now = Instant::now();
            map.retain(|_, v| {
                now.duration_since(v.completed_at).as_secs() < COMPLETED_SESSION_RETAIN_SECS
            });
            while map.len() >= MAX_RECENTLY_COMPLETED {
                if let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, v)| v.completed_at)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest_key);
                } else {
                    break;
                }
            }
        }
        map.insert(session_id.to_string(), recent);
    }

    async fn cleanup_receive_session(&self, session_id: &str) {
        self.receive_sessions.write().await.remove(session_id);
        self.controls
            .write()
            .await
            .remove(&(session_id.to_string(), TransferDirection::Receive));
        self.session_store.delete_async(session_id).await;
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_text_message(
        &self,
        peer_pubkey: [u8; 32],
        peer_ip: IpAddr,
        peer_port: u16,
        sender_name: String,
        message_id: String,
        text: String,
        sent_at_unix: u64,
    ) -> Result<(), String> {
        let cleaned = sanitize_text_message(&text)?;
        if message_id.trim().is_empty() || message_id.len() > 128 {
            return Err("ID pesan tidak valid".to_string());
        }
        if peer_port == 0 {
            return Err("Port perangkat tujuan tidak valid".to_string());
        }
        let safe_sender = sanitize_display_name(&sender_name, "Perangkat", 64);

        let target_addr = SocketAddr::new(peer_ip, peer_port);
        let mut tls_stream = tokio::time::timeout(
            CONNECT_TIMEOUT + HANDSHAKE_TIMEOUT,
            fs_ops::connect_tuned_tls(target_addr, &self.identity, peer_pubkey),
        )
        .await
        .map_err(|_| "Koneksi ke perangkat tujuan habis waktu (timeout)".to_string())??;

        let frame = Frame::TextMessage(TextMessagePayload {
            message_id: message_id.clone(),
            sender_name: safe_sender,
            text: cleaned,
            sent_at_unix,
        });
        if let Err(e) = write_frame_timeout(&mut tls_stream, &frame).await {
            let _ = tls_stream.shutdown().await;
            return Err(format!("Gagal mengirim pesan teks: {e}"));
        }

        let ack_res = tokio::time::timeout(
            Duration::from_secs(10),
            read_frame_bounded_pooled(&mut tls_stream, CHUNK_SIZE, false, None),
        )
        .await;
        let _ = tls_stream.shutdown().await;

        const UNSUPPORTED_TEXT_ERR: &str =
            "Perangkat tujuan belum mendukung Kirim Teks (versi aplikasi lebih lama)";

        let ack_frame = match ack_res {
            Ok(Ok(f)) => f,
            Ok(Err(ProtocolError::UnknownFrameType(_))) => {
                return Err(UNSUPPORTED_TEXT_ERR.to_string());
            }
            Ok(Err(ProtocolError::Io(ref io_err)))
                if matches!(
                    io_err.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::BrokenPipe
                ) =>
            {
                return Err(UNSUPPORTED_TEXT_ERR.to_string());
            }
            Ok(Err(e)) => {
                return Err(format!("Gagal membaca konfirmasi pesan: {e}"));
            }
            Err(_) => {
                return Err("Perangkat tujuan tidak merespons (timeout)".to_string());
            }
        };

        match ack_frame {
            Frame::TextAck(ack) => {
                if ack.message_id != message_id {
                    return Err("ID konfirmasi pesan tidak cocok".to_string());
                }
                if !ack.accepted {
                    let msg = match ack.reason.as_deref() {
                        Some("blocked") => "Pengirim diblokir oleh perangkat tujuan".to_string(),
                        Some("rate_limited") => {
                            "Terlalu banyak pesan, tunggu sebentar".to_string()
                        }
                        Some(other) if !other.trim().is_empty() => {
                            format!("Pesan ditolak: {other}")
                        }
                        _ => "Pesan ditolak oleh perangkat tujuan".to_string(),
                    };
                    return Err(msg);
                }
                Ok(())
            }
            _ => Err(UNSUPPORTED_TEXT_ERR.to_string()),
        }
    }
}
