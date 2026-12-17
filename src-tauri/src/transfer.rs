//! TCP file streaming engine with BLAKE3 verification, soft pause, and disconnect recovery.
//!
//! FastTransfer v2 — by TcalaNU (https://github.com/TcalaNU)

use std::collections::{HashMap, HashSet};
use std::io::SeekFrom;
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, Type};
use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, Mutex, Notify, OwnedMutexGuard, RwLock, Semaphore};
use uuid::Uuid;
use walkdir::WalkDir;

use crate::protocol::{
    read_frame, sanitize_relative_path, write_chunk_slice, write_frame, FileManifestEntry, Frame,
    OfferPayload, ProtocolError, CHUNK_SIZE, SOCKET_BUFFER_SIZE,
};

pub const DEFAULT_TRANSFER_PORT: u16 = 45889;
const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_millis(150);
const RECONNECT_BACKOFF_SECS: [u64; 5] = [1, 2, 4, 8, 16];
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CONCURRENT_CONNECTIONS: usize = 16;
const MAX_PENDING_OFFERS: usize = 16;
const MAX_OFFER_FILES: usize = 10_000;
const MAX_DISK_SCAN_DEPTH: usize = 8;
const DISK_SCAN_COOLDOWN: Duration = Duration::from_secs(5);

// TCP socket tuning (socket2)

pub fn create_tuned_tcp_listener(bind_addr: SocketAddr) -> std::io::Result<TcpListener> {
    let domain = if bind_addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    let _ = socket.set_nodelay(true);
    let _ = socket.set_send_buffer_size(SOCKET_BUFFER_SIZE);
    let _ = socket.set_recv_buffer_size(SOCKET_BUFFER_SIZE);
    socket.set_nonblocking(true)?;
    socket.bind(&SockAddr::from(bind_addr))?;
    socket.listen(128)?;

    let std_listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(std_listener)
}

pub fn tune_tcp_stream(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock_ref = SockRef::from(stream);
    let _ = sock_ref.set_send_buffer_size(SOCKET_BUFFER_SIZE);
    let _ = sock_ref.set_recv_buffer_size(SOCKET_BUFFER_SIZE);
}

pub async fn connect_tuned_tcp(target_addr: SocketAddr) -> std::io::Result<TcpStream> {
    let stream = TcpStream::connect(target_addr).await?;
    tune_tcp_stream(&stream);
    Ok(stream)
}

// Events and transfer status types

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
    pub eta_secs: u64,
    pub status: TransferStatus,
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
}

pub trait TransferEventSink: Send + Sync + 'static {
    fn on_incoming_request(&self, event: IncomingTransferRequestEvent);
    fn on_progress(&self, event: TransferProgressEvent);
    fn on_completed(&self, event: TransferCompletedEvent);
    fn on_error(&self, event: TransferErrorEvent);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlState {
    Running,
    Paused,
    Cancelled,
}

// Internal session state and helpers

struct SessionControl {
    tx: watch::Sender<ControlState>,
    resume_notify: Arc<Notify>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PartMetadata {
    session_id: String,
    file_index: u32,
    relative_path: String,
    total_size: u64,
    modified_unix: u64,
    chunk_size: usize,
}

struct ReceiveSessionMeta {
    session_id: String,
    sender_name: String,
    save_dir: PathBuf,
    files: Vec<FileManifestEntry>,
    total_bytes: u64,
    completed_files: HashMap<u32, [u8; 32]>,
    completed_bytes: u64,
    active_part_path: Option<PathBuf>,
    active_meta_path: Option<PathBuf>,
    session_lock: Arc<Mutex<()>>,
    gen_tx: watch::Sender<u64>,
    sink: Arc<dyn TransferEventSink>,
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
                    (remaining as f64 / self.smoothed_bps).ceil() as u64
                } else {
                    0
                };
                (speed_mbps, eta)
            }
            TransferStatus::Completed => {
                self.update_speed(now);
                let speed_mbps = (self.smoothed_bps / 1_048_576.0).max(0.0);
                (speed_mbps, 0)
            }
            _ => (0.0, 0),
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
}

fn part_file_path(final_path: &Path) -> PathBuf {
    let mut os = final_path.as_os_str().to_os_string();
    os.push(".part");
    PathBuf::from(os)
}

fn part_meta_path(final_path: &Path) -> PathBuf {
    let mut os = final_path.as_os_str().to_os_string();
    os.push(".part.meta");
    PathBuf::from(os)
}

async fn write_part_metadata(meta_path: &Path, metadata: &PartMetadata) -> std::io::Result<()> {
    let bytes = serde_json::to_vec_pretty(metadata)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    tokio::fs::write(meta_path, bytes).await
}

fn spawn_frame_reader(
    mut read_half: OwnedReadHalf,
    capacity: usize,
) -> (
    mpsc::Receiver<Result<Frame, ProtocolError>>,
    tokio::task::JoinHandle<()>,
) {
    let (tx, rx) = mpsc::channel(capacity);
    let handle = tokio::spawn(async move {
        loop {
            let res = read_frame(&mut read_half).await;
            let is_err = res.is_err();
            if tx.send(res).await.is_err() || is_err {
                break;
            }
        }
    });
    (rx, handle)
}

async fn hash_file_prefix(
    file: &mut File,
    bytes_to_hash: u64,
    buf: &mut [u8],
) -> std::io::Result<blake3::Hasher> {
    file.seek(SeekFrom::Start(0)).await?;
    let mut hasher = blake3::Hasher::new();
    let mut remaining = bytes_to_hash;
    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        let n = file.read(&mut buf[..to_read]).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unexpected EOF while re-hashing file prefix",
            ));
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    file.seek(SeekFrom::Start(bytes_to_hash)).await?;
    Ok(hasher)
}

fn collect_files_to_send(
    paths: &[String],
) -> Result<(Vec<(PathBuf, FileManifestEntry)>, u64), String> {
    if paths.is_empty() {
        return Err("No files or folders selected".to_string());
    }

    let mut collected: Vec<(PathBuf, FileManifestEntry)> = Vec::new();
    let mut total_bytes: u64 = 0;

    for raw in paths {
        let path = PathBuf::from(raw);
        let meta = std::fs::metadata(&path)
            .map_err(|e| format!("Failed to access '{}': {e}", path.display()))?;

        if meta.is_file() {
            let file_name = path
                .file_name()
                .ok_or_else(|| format!("Invalid file name for '{}'", path.display()))?
                .to_string_lossy()
                .to_string();
            sanitize_relative_path(&file_name)
                .map_err(|e| format!("Invalid relative path '{}': {e}", file_name))?;

            let size = meta.len();
            let modified_unix = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);

            let index = u32::try_from(collected.len())
                .map_err(|_| "Too many files selected".to_string())?;
            collected.push((
                path,
                FileManifestEntry {
                    index,
                    relative_path: file_name,
                    size,
                    modified_unix,
                },
            ));
            total_bytes = total_bytes.saturating_add(size);
        } else if meta.is_dir() {
            let root_name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "folder".to_string());

            for entry_res in WalkDir::new(&path).follow_links(false) {
                let entry = entry_res
                    .map_err(|e| format!("Failed while scanning '{}': {e}", path.display()))?;
                if !entry.file_type().is_file() {
                    continue;
                }

                let rel_inside = entry
                    .path()
                    .strip_prefix(&path)
                    .map_err(|e| format!("Failed to compute relative path: {e}"))?;

                let mut parts: Vec<String> = Vec::new();
                parts.push(root_name.clone());
                for comp in rel_inside.components() {
                    if let Component::Normal(seg) = comp {
                        parts.push(seg.to_string_lossy().to_string());
                    }
                }
                let relative_path = parts.join("/");
                sanitize_relative_path(&relative_path)
                    .map_err(|e| format!("Invalid relative path '{}': {e}", relative_path))?;

                let fmeta = entry.metadata().map_err(|e| {
                    format!("Failed to read metadata for '{}': {e}", entry.path().display())
                })?;
                let size = fmeta.len();
                let modified_unix = fmeta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);

                let index = u32::try_from(collected.len())
                    .map_err(|_| "Too many files selected".to_string())?;
                collected.push((
                    entry.into_path(),
                    FileManifestEntry {
                        index,
                        relative_path,
                        size,
                        modified_unix,
                    },
                ));
                total_bytes = total_bytes.saturating_add(size);
            }
        }
    }

    if collected.is_empty() {
        return Err("No files found in the selected paths".to_string());
    }

    Ok((collected, total_bytes))
}

async fn resolve_non_colliding_path(final_path: &Path) -> PathBuf {
    if !tokio::fs::try_exists(final_path).await.unwrap_or(false) {
        return final_path.to_path_buf();
    }

    let parent = final_path.parent().unwrap_or_else(|| Path::new(""));
    let stem = final_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let ext = final_path
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();

    for n in 1u32..=10_000 {
        let candidate = parent.join(format!("{stem} ({n}){ext}"));
        if !tokio::fs::try_exists(&candidate).await.unwrap_or(false) {
            return candidate;
        }
    }

    parent.join(format!("{stem} ({}){ext}", Uuid::new_v4()))
}

fn find_part_metadata_on_disk(
    receive_dir: &Path,
    session_id: &str,
    file_index: u32,
) -> Option<PartMetadata> {
    for entry in WalkDir::new(receive_dir)
        .max_depth(MAX_DISK_SCAN_DEPTH)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy();
        if !name.ends_with(".part.meta") {
            continue;
        }
        if let Ok(bytes) = std::fs::read(entry.path()) {
            if let Ok(meta) = serde_json::from_slice::<PartMetadata>(&bytes) {
                if meta.session_id == session_id
                    && meta.file_index == file_index
                    && meta.chunk_size == CHUNK_SIZE
                    && sanitize_relative_path(&meta.relative_path).is_ok()
                {
                    return Some(meta);
                }
            }
        }
    }
    None
}

// TransferManager

pub struct TransferManager {
    receive_dir: RwLock<PathBuf>,
    auto_accept: RwLock<bool>,
    pending_offers: RwLock<HashMap<String, oneshot::Sender<bool>>>,
    controls: RwLock<HashMap<String, SessionControl>>,
    receive_sessions: RwLock<HashMap<String, Arc<Mutex<ReceiveSessionMeta>>>>,
    conn_semaphore: Arc<Semaphore>,
    last_disk_scan: Mutex<Option<Instant>>,
}

impl TransferManager {
    pub fn new(receive_dir: PathBuf, auto_accept: bool) -> Self {
        Self {
            receive_dir: RwLock::new(receive_dir),
            auto_accept: RwLock::new(auto_accept),
            pending_offers: RwLock::new(HashMap::new()),
            controls: RwLock::new(HashMap::new()),
            receive_sessions: RwLock::new(HashMap::new()),
            conn_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS)),
            last_disk_scan: Mutex::new(None),
        }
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

    pub async fn start_listener(
        self: &Arc<Self>,
        sink: Arc<dyn TransferEventSink>,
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

        let manager = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, peer_addr)) => {
                        let Ok(permit) = Arc::clone(&manager.conn_semaphore).try_acquire_owned()
                        else {
                            drop(stream);
                            continue;
                        };
                        tune_tcp_stream(&stream);
                        let mgr = Arc::clone(&manager);
                        let sink_clone = Arc::clone(&sink);
                        tokio::spawn(async move {
                            let _permit = permit;
                            handle_incoming_connection(mgr, stream, peer_addr, sink_clone).await;
                        });
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        });

        Ok(port)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn start_send(
        self: &Arc<Self>,
        local_id: String,
        local_name: String,
        local_ip: String,
        target_ip: String,
        target_port: u16,
        peer_name: String,
        paths: Vec<String>,
        sink: Arc<dyn TransferEventSink>,
    ) -> Result<String, String> {
        let ip: IpAddr = target_ip
            .parse()
            .map_err(|e| format!("Invalid target IP '{target_ip}': {e}"))?;
        let target_addr = SocketAddr::new(ip, target_port);

        let (files, total_bytes) = tokio::task::spawn_blocking(move || collect_files_to_send(&paths))
            .await
            .map_err(|e| format!("Failed to scan files: {e}"))??;

        let session_id = Uuid::new_v4().to_string();
        let (ctrl_tx, ctrl_rx) = watch::channel(ControlState::Running);
        let resume_notify = Arc::new(Notify::new());

        {
            let mut controls = self.controls.write().await;
            controls.insert(
                session_id.clone(),
                SessionControl {
                    tx: ctrl_tx.clone(),
                    resume_notify: Arc::clone(&resume_notify),
                },
            );
        }

        let manager = Arc::clone(self);
        let sid_clone = session_id.clone();
        tokio::spawn(async move {
            run_sender_session(
                manager,
                sid_clone,
                local_id,
                local_name,
                local_ip,
                target_addr,
                peer_name,
                files,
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
        let tx = {
            let mut pending = self.pending_offers.write().await;
            pending.remove(session_id)
        };
        match tx {
            Some(sender) => sender
                .send(true)
                .map_err(|_| "Transfer offer is no longer waiting for response".to_string()),
            None => Err(format!("No pending transfer offer for session '{session_id}'")),
        }
    }

    pub async fn reject_transfer(&self, session_id: &str) -> Result<(), String> {
        let tx = {
            let mut pending = self.pending_offers.write().await;
            pending.remove(session_id)
        };
        match tx {
            Some(sender) => sender
                .send(false)
                .map_err(|_| "Transfer offer is no longer waiting for response".to_string()),
            None => Err(format!("No pending transfer offer for session '{session_id}'")),
        }
    }

    pub async fn pause_transfer(&self, session_id: &str) -> Result<(), String> {
        let controls = self.controls.read().await;
        let ctrl = controls
            .get(session_id)
            .ok_or_else(|| format!("No active transfer session '{session_id}'"))?;
        if *ctrl.tx.borrow() == ControlState::Cancelled {
            return Err("Transfer has already been cancelled".to_string());
        }
        let _ = ctrl.tx.send(ControlState::Paused);
        Ok(())
    }

    pub async fn resume_transfer(&self, session_id: &str) -> Result<(), String> {
        let controls = self.controls.read().await;
        let ctrl = controls
            .get(session_id)
            .ok_or_else(|| format!("No active transfer session '{session_id}'"))?;
        if *ctrl.tx.borrow() == ControlState::Cancelled {
            return Err("Transfer has already been cancelled".to_string());
        }
        let _ = ctrl.tx.send(ControlState::Running);
        ctrl.resume_notify.notify_waiters();
        Ok(())
    }

    pub async fn cancel_transfer(&self, session_id: &str) -> Result<(), String> {
        let mut found = false;

        if let Some(offer_tx) = self.pending_offers.write().await.remove(session_id) {
            let _ = offer_tx.send(false);
            found = true;
        }

        {
            let controls = self.controls.read().await;
            if let Some(ctrl) = controls.get(session_id) {
                let _ = ctrl.tx.send(ControlState::Cancelled);
                ctrl.resume_notify.notify_waiters();
                found = true;
            }
        }

        // If this is a disconnected receive session sitting in Reconnecting state,
        // clean up its .part and .part.meta immediately.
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
                let (part_path, meta_path, sink, sender_name, total_files, total_bytes, completed_bytes) = {
                    let mut meta = meta_arc.lock().await;
                    (
                        meta.active_part_path.take(),
                        meta.active_meta_path.take(),
                        Arc::clone(&meta.sink),
                        meta.sender_name.clone(),
                        meta.files.len() as u32,
                        meta.total_bytes,
                        meta.completed_bytes,
                    )
                };
                if let Some(p) = part_path {
                    let _ = tokio::fs::remove_file(p).await;
                }
                if let Some(m) = meta_path {
                    let _ = tokio::fs::remove_file(m).await;
                }
                self.receive_sessions.write().await.remove(session_id);
                self.controls.write().await.remove(session_id);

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

        if found {
            Ok(())
        } else {
            Err(format!("No active transfer session '{session_id}'"))
        }
    }

    async fn register_control(&self, session_id: &str) -> (watch::Sender<ControlState>, watch::Receiver<ControlState>) {
        let (tx, rx) = watch::channel(ControlState::Running);
        let mut controls = self.controls.write().await;
        controls.insert(
            session_id.to_string(),
            SessionControl {
                tx: tx.clone(),
                resume_notify: Arc::new(Notify::new()),
            },
        );
        (tx, rx)
    }

    async fn subscribe_control(&self, session_id: &str) -> watch::Receiver<ControlState> {
        let controls = self.controls.read().await;
        if let Some(ctrl) = controls.get(session_id) {
            return ctrl.tx.subscribe();
        }
        drop(controls);
        let (_tx, rx) = self.register_control(session_id).await;
        rx
    }

    async fn cleanup_control(&self, session_id: &str) {
        self.controls.write().await.remove(session_id);
    }

    async fn cleanup_receive_session(&self, session_id: &str) {
        self.receive_sessions.write().await.remove(session_id);
        self.controls.write().await.remove(session_id);
    }
}

// Sender session engine

enum SendFileOutcome {
    Completed,
    Disconnected,
    Cancelled,
    FatalError(String),
}

enum ReconnectOutcome {
    Reconnected {
        write_half: OwnedWriteHalf,
        frame_rx: mpsc::Receiver<Result<Frame, ProtocolError>>,
        reader_handle: tokio::task::JoinHandle<()>,
        resume_offset: u64,
    },
    Cancelled,
    FatalError(String),
}

#[allow(clippy::too_many_arguments)]
async fn run_sender_session(
    manager: Arc<TransferManager>,
    session_id: String,
    local_id: String,
    local_name: String,
    local_ip: String,
    target_addr: SocketAddr,
    peer_name: String,
    files: Vec<(PathBuf, FileManifestEntry)>,
    total_bytes: u64,
    ctrl_tx: watch::Sender<ControlState>,
    mut ctrl_rx: watch::Receiver<ControlState>,
    resume_notify: Arc<Notify>,
    sink: Arc<dyn TransferEventSink>,
) {
    let total_files = files.len() as u32;
    let first_name = files
        .first()
        .map(|(_, e)| e.relative_path.as_str())
        .unwrap_or("");
    let mut progress =
        ProgressTracker::new(&session_id, "send", &peer_name, total_files, total_bytes);
    progress.emit_forced(&sink, first_name, 0, 0, TransferStatus::Pending);

    // Connect TCP
    let stream = match tokio::time::timeout(CONNECT_TIMEOUT, connect_tuned_tcp(target_addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            progress.emit_forced(&sink, first_name, 0, 0, TransferStatus::Error);
            sink.on_error(TransferErrorEvent {
                session_id: session_id.clone(),
                direction: "send".to_string(),
                message: format!("Failed to connect to {peer_name} ({target_addr}): {e}"),
            });
            manager.cleanup_control(&session_id).await;
            return;
        }
        Err(_) => {
            progress.emit_forced(&sink, first_name, 0, 0, TransferStatus::Error);
            sink.on_error(TransferErrorEvent {
                session_id: session_id.clone(),
                direction: "send".to_string(),
                message: format!("Timed out connecting to {peer_name} ({target_addr})"),
            });
            manager.cleanup_control(&session_id).await;
            return;
        }
    };

    let (read_half, mut write_half) = stream.into_split();
    let (mut frame_rx, mut reader_handle) = spawn_frame_reader(read_half, 16);

    // Send offer manifest
    let manifest: Vec<FileManifestEntry> = files.iter().map(|(_, e)| e.clone()).collect();
    let offer = Frame::Offer(OfferPayload {
        session_id: session_id.clone(),
        sender_id: local_id,
        sender_name: local_name,
        sender_ip: local_ip,
        files: manifest,
        total_bytes,
    });

    if let Err(e) = write_frame(&mut write_half, &offer).await {
        reader_handle.abort();
        progress.emit_forced(&sink, first_name, 0, 0, TransferStatus::Error);
        sink.on_error(TransferErrorEvent {
            session_id: session_id.clone(),
            direction: "send".to_string(),
            message: format!("Failed to send transfer offer: {e}"),
        });
        manager.cleanup_control(&session_id).await;
        return;
    }

    // Wait for receiver decision
    loop {
        tokio::select! {
            biased;
            changed = ctrl_rx.changed() => {
                if changed.is_err() || *ctrl_rx.borrow_and_update() == ControlState::Cancelled {
                    let _ = write_frame(&mut write_half, &Frame::Cancel {
                        session_id: session_id.clone(),
                        reason: "Cancelled by sender".to_string(),
                    }).await;
                    reader_handle.abort();
                    progress.emit_forced(&sink, first_name, 0, 0, TransferStatus::Cancelled);
                    manager.cleanup_control(&session_id).await;
                    return;
                }
            }
            maybe_frame = frame_rx.recv() => {
                match maybe_frame {
                    Some(Ok(Frame::Accept { .. })) => break,
                    Some(Ok(Frame::Reject { reason, .. })) => {
                        reader_handle.abort();
                        progress.emit_forced(&sink, first_name, 0, 0, TransferStatus::Cancelled);
                        sink.on_error(TransferErrorEvent {
                            session_id: session_id.clone(),
                            direction: "send".to_string(),
                            message: format!("Transfer rejected by {peer_name}: {reason}"),
                        });
                        manager.cleanup_control(&session_id).await;
                        return;
                    }
                    Some(Ok(Frame::Cancel { .. })) => {
                        reader_handle.abort();
                        progress.emit_forced(&sink, first_name, 0, 0, TransferStatus::Cancelled);
                        manager.cleanup_control(&session_id).await;
                        return;
                    }
                    Some(Ok(_)) => {
                        reader_handle.abort();
                        progress.emit_forced(&sink, first_name, 0, 0, TransferStatus::Error);
                        sink.on_error(TransferErrorEvent {
                            session_id: session_id.clone(),
                            direction: "send".to_string(),
                            message: "Unexpected frame received while waiting for Accept".to_string(),
                        });
                        manager.cleanup_control(&session_id).await;
                        return;
                    }
                    Some(Err(e)) => {
                        reader_handle.abort();
                        progress.emit_forced(&sink, first_name, 0, 0, TransferStatus::Error);
                        sink.on_error(TransferErrorEvent {
                            session_id: session_id.clone(),
                            direction: "send".to_string(),
                            message: format!("Connection lost while waiting for approval: {e}"),
                        });
                        manager.cleanup_control(&session_id).await;
                        return;
                    }
                    None => {
                        reader_handle.abort();
                        progress.emit_forced(&sink, first_name, 0, 0, TransferStatus::Error);
                        sink.on_error(TransferErrorEvent {
                            session_id: session_id.clone(),
                            direction: "send".to_string(),
                            message: "Peer closed connection before accepting transfer".to_string(),
                        });
                        manager.cleanup_control(&session_id).await;
                        return;
                    }
                }
            }
        }
    }

    // Stream files sequentially using a single reusable 512 KB buffer
    let mut chunk_buf = vec![0u8; CHUNK_SIZE];
    let mut file_idx: usize = 0;
    let mut completed_bytes: u64 = 0;
    let mut resume_offset_opt: Option<u64> = None;
    let mut remote_paused = false;

    while file_idx < files.len() {
        let (local_path, entry) = &files[file_idx];

        let outcome = send_single_file(
            &session_id,
            local_path,
            entry,
            completed_bytes,
            resume_offset_opt.take(),
            &mut remote_paused,
            &mut write_half,
            &mut frame_rx,
            &mut ctrl_rx,
            &mut chunk_buf,
            &mut progress,
            &sink,
        )
        .await;

        match outcome {
            SendFileOutcome::Completed => {
                completed_bytes = completed_bytes.saturating_add(entry.size);
                file_idx += 1;
                if file_idx < files.len() {
                    progress.emit_forced(
                        &sink,
                        &entry.relative_path,
                        entry.index,
                        completed_bytes,
                        TransferStatus::Transferring,
                    );
                }
            }
            SendFileOutcome::Cancelled => {
                reader_handle.abort();
                progress.emit_forced(
                    &sink,
                    &entry.relative_path,
                    entry.index,
                    completed_bytes,
                    TransferStatus::Cancelled,
                );
                manager.cleanup_control(&session_id).await;
                return;
            }
            SendFileOutcome::FatalError(message) => {
                reader_handle.abort();
                progress.emit_forced(
                    &sink,
                    &entry.relative_path,
                    entry.index,
                    completed_bytes,
                    TransferStatus::Error,
                );
                sink.on_error(TransferErrorEvent {
                    session_id: session_id.clone(),
                    direction: "send".to_string(),
                    message,
                });
                manager.cleanup_control(&session_id).await;
                return;
            }
            SendFileOutcome::Disconnected => {
                reader_handle.abort();
                drop(write_half);
                remote_paused = false;

                match sender_reconnect_loop(
                    target_addr,
                    &session_id,
                    entry,
                    completed_bytes,
                    &ctrl_tx,
                    &mut ctrl_rx,
                    &resume_notify,
                    &mut progress,
                    &sink,
                )
                .await
                {
                    ReconnectOutcome::Reconnected {
                        write_half: new_writer,
                        frame_rx: new_rx,
                        reader_handle: new_handle,
                        resume_offset,
                    } => {
                        write_half = new_writer;
                        frame_rx = new_rx;
                        reader_handle = new_handle;
                        resume_offset_opt = Some(resume_offset);
                    }
                    ReconnectOutcome::Cancelled => {
                        progress.emit_forced(
                            &sink,
                            &entry.relative_path,
                            entry.index,
                            completed_bytes,
                            TransferStatus::Cancelled,
                        );
                        manager.cleanup_control(&session_id).await;
                        return;
                    }
                    ReconnectOutcome::FatalError(message) => {
                        progress.emit_forced(
                            &sink,
                            &entry.relative_path,
                            entry.index,
                            completed_bytes,
                            TransferStatus::Error,
                        );
                        sink.on_error(TransferErrorEvent {
                            session_id: session_id.clone(),
                            direction: "send".to_string(),
                            message,
                        });
                        manager.cleanup_control(&session_id).await;
                        return;
                    }
                }
            }
        }
    }

    reader_handle.abort();
    let last_name = files
        .last()
        .map(|(_, e)| e.relative_path.as_str())
        .unwrap_or("");
    let last_idx = files.last().map(|(_, e)| e.index).unwrap_or(0);
    progress.emit_forced(
        &sink,
        last_name,
        last_idx,
        total_bytes,
        TransferStatus::Completed,
    );
    sink.on_completed(TransferCompletedEvent {
        session_id: session_id.clone(),
        direction: "send".to_string(),
        peer_name,
        file_count: files.len(),
        total_bytes,
        save_dir: None,
    });
    manager.cleanup_control(&session_id).await;
}

#[allow(clippy::too_many_arguments)]
async fn send_single_file(
    session_id: &str,
    local_path: &Path,
    entry: &FileManifestEntry,
    completed_bytes: u64,
    resume_offset: Option<u64>,
    remote_paused: &mut bool,
    write_half: &mut OwnedWriteHalf,
    frame_rx: &mut mpsc::Receiver<Result<Frame, ProtocolError>>,
    ctrl_rx: &mut watch::Receiver<ControlState>,
    chunk_buf: &mut [u8],
    progress: &mut ProgressTracker,
    sink: &Arc<dyn TransferEventSink>,
) -> SendFileOutcome {
    let mut file = match File::open(local_path).await {
        Ok(f) => f,
        Err(e) => {
            return SendFileOutcome::FatalError(format!(
                "Failed to open '{}': {e}",
                local_path.display()
            ));
        }
    };

    let (mut hasher, mut file_offset) = match resume_offset {
        None => {
            let start_frame = Frame::FileStart {
                file_index: entry.index,
                relative_path: entry.relative_path.clone(),
                total_size: entry.size,
            };
            if write_frame(write_half, &start_frame).await.is_err() {
                return SendFileOutcome::Disconnected;
            }
            progress.emit_forced(
                sink,
                &entry.relative_path,
                entry.index,
                completed_bytes,
                TransferStatus::Transferring,
            );
            (blake3::Hasher::new(), 0u64)
        }
        Some(offset) => {
            if offset > entry.size {
                return SendFileOutcome::FatalError(format!(
                    "Receiver requested resume offset {} exceeding file size {}",
                    offset, entry.size
                ));
            }
            let h = match hash_file_prefix(&mut file, offset, chunk_buf).await {
                Ok(h) => h,
                Err(e) => {
                    return SendFileOutcome::FatalError(format!(
                        "Failed to re-hash '{}' up to offset {offset}: {e}",
                        local_path.display()
                    ));
                }
            };
            progress.reset_speed_window();
            progress.emit_forced(
                sink,
                &entry.relative_path,
                entry.index,
                completed_bytes.saturating_add(offset),
                TransferStatus::Transferring,
            );
            (h, offset)
        }
    };

    let mut sent_local_pause_frame = false;

    while file_offset < entry.size {
        // Poll any inbound control frames without blocking streaming
        loop {
            match frame_rx.try_recv() {
                Ok(Ok(Frame::Cancel { .. })) => return SendFileOutcome::Cancelled,
                Ok(Ok(Frame::Pause { .. })) => {
                    *remote_paused = true;
                }
                Ok(Ok(Frame::ResumeAck { .. })) => {
                    *remote_paused = false;
                }
                Ok(Ok(Frame::VerifyErr { message, .. })) => {
                    return SendFileOutcome::FatalError(message);
                }
                Ok(Ok(_)) => {}
                Ok(Err(_)) | Err(mpsc::error::TryRecvError::Disconnected) => {
                    return SendFileOutcome::Disconnected;
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
            }
        }

        let local_state = *ctrl_rx.borrow_and_update();
        if local_state == ControlState::Cancelled {
            let _ = write_frame(
                write_half,
                &Frame::Cancel {
                    session_id: session_id.to_string(),
                    reason: "Cancelled by sender".to_string(),
                },
            )
            .await;
            return SendFileOutcome::Cancelled;
        }

        if local_state == ControlState::Paused || *remote_paused {
            if local_state == ControlState::Paused && !sent_local_pause_frame {
                if write_frame(
                    write_half,
                    &Frame::Pause {
                        session_id: session_id.to_string(),
                    },
                )
                .await
                .is_err()
                {
                    return SendFileOutcome::Disconnected;
                }
                sent_local_pause_frame = true;
            }

            progress.reset_speed_window();
            progress.emit_forced(
                sink,
                &entry.relative_path,
                entry.index,
                completed_bytes.saturating_add(file_offset),
                TransferStatus::Paused,
            );

            // Soft pause: keep TCP open and BLAKE3 hasher in memory
            while *ctrl_rx.borrow_and_update() == ControlState::Paused || *remote_paused {
                tokio::select! {
                    biased;
                    changed = ctrl_rx.changed() => {
                        if changed.is_err() {
                            return SendFileOutcome::Cancelled;
                        }
                        let st = *ctrl_rx.borrow_and_update();
                        if st == ControlState::Cancelled {
                            let _ = write_frame(
                                write_half,
                                &Frame::Cancel {
                                    session_id: session_id.to_string(),
                                    reason: "Cancelled by sender".to_string(),
                                },
                            )
                            .await;
                            return SendFileOutcome::Cancelled;
                        } else if st == ControlState::Paused && !sent_local_pause_frame {
                            if write_frame(
                                write_half,
                                &Frame::Pause {
                                    session_id: session_id.to_string(),
                                },
                            )
                            .await
                            .is_err()
                            {
                                return SendFileOutcome::Disconnected;
                            }
                            sent_local_pause_frame = true;
                        }
                    }
                    maybe_frame = frame_rx.recv() => {
                        match maybe_frame {
                            Some(Ok(Frame::Cancel { .. })) => return SendFileOutcome::Cancelled,
                            Some(Ok(Frame::Pause { .. })) => {
                                *remote_paused = true;
                            }
                            Some(Ok(Frame::ResumeAck { .. })) => {
                                *remote_paused = false;
                            }
                            Some(Ok(Frame::VerifyErr { message, .. })) => {
                                return SendFileOutcome::FatalError(message);
                            }
                            Some(Ok(_)) => {}
                            Some(Err(_)) | None => return SendFileOutcome::Disconnected,
                        }
                    }
                }
            }

            sent_local_pause_frame = false;
            progress.reset_speed_window();
            progress.emit_forced(
                sink,
                &entry.relative_path,
                entry.index,
                completed_bytes.saturating_add(file_offset),
                TransferStatus::Transferring,
            );
            continue;
        }

        // Fill up to CHUNK_SIZE bytes (bounded by remaining file size)
        let remaining = entry.size - file_offset;
        let target_len = (remaining as usize).min(chunk_buf.len());
        let mut filled = 0usize;
        while filled < target_len {
            match file.read(&mut chunk_buf[filled..target_len]).await {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) => {
                    return SendFileOutcome::FatalError(format!(
                        "Failed reading '{}': {e}",
                        local_path.display()
                    ));
                }
            }
        }

        if filled == 0 {
            return SendFileOutcome::FatalError(format!(
                "Source file '{}' shrank unexpectedly during transfer",
                local_path.display()
            ));
        }

        hasher.update(&chunk_buf[..filled]);
        if write_chunk_slice(write_half, file_offset, &chunk_buf[..filled])
            .await
            .is_err()
        {
            return SendFileOutcome::Disconnected;
        }

        file_offset = file_offset.saturating_add(filled as u64);
        progress.record_bytes(filled as u64);
        progress.maybe_emit(
            sink,
            &entry.relative_path,
            entry.index,
            completed_bytes.saturating_add(file_offset),
            TransferStatus::Transferring,
        );
    }

    // Send FileEnd with final BLAKE3 hash
    let blake3_hash: [u8; 32] = *hasher.finalize().as_bytes();
    if write_frame(
        write_half,
        &Frame::FileEnd {
            file_index: entry.index,
            blake3_hash,
        },
    )
    .await
    .is_err()
    {
        return SendFileOutcome::Disconnected;
    }

    // Wait for VerifyOk / VerifyErr
    loop {
        tokio::select! {
            biased;
            changed = ctrl_rx.changed() => {
                if changed.is_err() || *ctrl_rx.borrow_and_update() == ControlState::Cancelled {
                    let _ = write_frame(
                        write_half,
                        &Frame::Cancel {
                            session_id: session_id.to_string(),
                            reason: "Cancelled by sender".to_string(),
                        },
                    )
                    .await;
                    return SendFileOutcome::Cancelled;
                }
            }
            maybe_frame = frame_rx.recv() => {
                match maybe_frame {
                    Some(Ok(Frame::VerifyOk { file_index })) if file_index == entry.index => {
                        return SendFileOutcome::Completed;
                    }
                    Some(Ok(Frame::VerifyErr { message, .. })) => {
                        return SendFileOutcome::FatalError(format!(
                            "Integrity verification failed for '{}': {message}",
                            entry.relative_path
                        ));
                    }
                    Some(Ok(Frame::Cancel { .. })) => return SendFileOutcome::Cancelled,
                    Some(Ok(Frame::Pause { .. })) => {
                        *remote_paused = true;
                    }
                    Some(Ok(Frame::ResumeAck { .. })) => {
                        *remote_paused = false;
                    }
                    Some(Ok(_)) => {}
                    Some(Err(_)) | None => return SendFileOutcome::Disconnected,
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn sender_reconnect_loop(
    target_addr: SocketAddr,
    session_id: &str,
    entry: &FileManifestEntry,
    completed_bytes: u64,
    ctrl_tx: &watch::Sender<ControlState>,
    ctrl_rx: &mut watch::Receiver<ControlState>,
    resume_notify: &Arc<Notify>,
    progress: &mut ProgressTracker,
    sink: &Arc<dyn TransferEventSink>,
) -> ReconnectOutcome {
    let mut manual_immediate_attempt = false;

    loop {
        progress.reset_speed_window();
        progress.emit_forced(
            sink,
            &entry.relative_path,
            entry.index,
            completed_bytes,
            TransferStatus::Reconnecting,
        );

        let delays: &[u64] = if manual_immediate_attempt {
            &[0, 1, 2, 4, 8, 16]
        } else {
            &RECONNECT_BACKOFF_SECS
        };
        manual_immediate_attempt = false;

        for &delay_secs in delays {
            if delay_secs > 0 {
                let sleep = tokio::time::sleep(Duration::from_secs(delay_secs));
                tokio::pin!(sleep);
                loop {
                    tokio::select! {
                        biased;
                        changed = ctrl_rx.changed() => {
                            if changed.is_err() {
                                return ReconnectOutcome::Cancelled;
                            }
                            let state = *ctrl_rx.borrow_and_update();
                            match state {
                                ControlState::Cancelled => return ReconnectOutcome::Cancelled,
                                ControlState::Paused => {
                                    progress.emit_forced(
                                        sink,
                                        &entry.relative_path,
                                        entry.index,
                                        completed_bytes,
                                        TransferStatus::Paused,
                                    );
                                    // Wait until user resumes or cancels
                                    loop {
                                        let cur = *ctrl_rx.borrow_and_update();
                                        if cur != ControlState::Paused {
                                            break;
                                        }
                                        if ctrl_rx.changed().await.is_err() {
                                            return ReconnectOutcome::Cancelled;
                                        }
                                    }
                                    if *ctrl_rx.borrow_and_update() == ControlState::Cancelled {
                                        return ReconnectOutcome::Cancelled;
                                    }
                                    progress.emit_forced(
                                        sink,
                                        &entry.relative_path,
                                        entry.index,
                                        completed_bytes,
                                        TransferStatus::Reconnecting,
                                    );
                                    break;
                                }
                                ControlState::Running => {}
                            }
                        }
                        _ = resume_notify.notified() => {
                            if *ctrl_rx.borrow_and_update() == ControlState::Cancelled {
                                return ReconnectOutcome::Cancelled;
                            }
                            break;
                        }
                        _ = &mut sleep => {
                            break;
                        }
                    }
                }
            }

            if *ctrl_rx.borrow_and_update() == ControlState::Cancelled {
                return ReconnectOutcome::Cancelled;
            }

            match attempt_resume_handshake(target_addr, session_id, entry.index, ctrl_rx).await {
                HandshakeAttempt::Success {
                    write_half,
                    frame_rx,
                    reader_handle,
                    resume_offset,
                } => {
                    return ReconnectOutcome::Reconnected {
                        write_half,
                        frame_rx,
                        reader_handle,
                        resume_offset,
                    };
                }
                HandshakeAttempt::Retry => continue,
                HandshakeAttempt::Cancelled => return ReconnectOutcome::Cancelled,
                HandshakeAttempt::Fatal(msg) => return ReconnectOutcome::FatalError(msg),
            }
        }

        // Auto-reconnect attempts exhausted -> transition to Paused and wait for manual Resume or Cancel
        ctrl_tx.send_if_modified(|state| {
            if *state == ControlState::Cancelled {
                false
            } else {
                *state = ControlState::Paused;
                true
            }
        });
        match *ctrl_rx.borrow_and_update() {
            ControlState::Cancelled => return ReconnectOutcome::Cancelled,
            ControlState::Running => {
                manual_immediate_attempt = true;
                continue;
            }
            ControlState::Paused => {}
        }
        progress.reset_speed_window();
        progress.emit_forced(
            sink,
            &entry.relative_path,
            entry.index,
            completed_bytes,
            TransferStatus::Paused,
        );

        loop {
            tokio::select! {
                biased;
                changed = ctrl_rx.changed() => {
                    if changed.is_err() {
                        return ReconnectOutcome::Cancelled;
                    }
                    match *ctrl_rx.borrow_and_update() {
                        ControlState::Cancelled => return ReconnectOutcome::Cancelled,
                        ControlState::Running => {
                            manual_immediate_attempt = true;
                            break;
                        }
                        ControlState::Paused => {}
                    }
                }
                _ = resume_notify.notified() => {
                    match *ctrl_rx.borrow_and_update() {
                        ControlState::Cancelled => return ReconnectOutcome::Cancelled,
                        ControlState::Running => {
                            manual_immediate_attempt = true;
                            break;
                        }
                        ControlState::Paused => {}
                    }
                }
            }
        }
    }
}

enum HandshakeAttempt {
    Success {
        write_half: OwnedWriteHalf,
        frame_rx: mpsc::Receiver<Result<Frame, ProtocolError>>,
        reader_handle: tokio::task::JoinHandle<()>,
        resume_offset: u64,
    },
    Retry,
    Cancelled,
    Fatal(String),
}

async fn attempt_resume_handshake(
    target_addr: SocketAddr,
    session_id: &str,
    file_index: u32,
    ctrl_rx: &mut watch::Receiver<ControlState>,
) -> HandshakeAttempt {
    let connect_fut = tokio::time::timeout(CONNECT_TIMEOUT, connect_tuned_tcp(target_addr));
    let stream = tokio::select! {
        biased;
        changed = ctrl_rx.changed() => {
            if changed.is_err() || *ctrl_rx.borrow_and_update() == ControlState::Cancelled {
                return HandshakeAttempt::Cancelled;
            }
            return HandshakeAttempt::Retry;
        }
        res = connect_fut => {
            match res {
                Ok(Ok(s)) => s,
                _ => return HandshakeAttempt::Retry,
            }
        }
    };

    let (read_half, mut write_half) = stream.into_split();
    let (mut frame_rx, reader_handle) = spawn_frame_reader(read_half, 16);

    if write_frame(
        &mut write_half,
        &Frame::ResumeReq {
            session_id: session_id.to_string(),
            file_index,
        },
    )
    .await
    .is_err()
    {
        reader_handle.abort();
        return HandshakeAttempt::Retry;
    }

    let deadline = tokio::time::sleep(HANDSHAKE_TIMEOUT);
    tokio::pin!(deadline);

    loop {
        tokio::select! {
            biased;
            changed = ctrl_rx.changed() => {
                if changed.is_err() || *ctrl_rx.borrow_and_update() == ControlState::Cancelled {
                    let _ = write_frame(&mut write_half, &Frame::Cancel {
                        session_id: session_id.to_string(),
                        reason: "Cancelled by sender".to_string(),
                    }).await;
                    reader_handle.abort();
                    return HandshakeAttempt::Cancelled;
                }
            }
            _ = &mut deadline => {
                reader_handle.abort();
                return HandshakeAttempt::Retry;
            }
            maybe_frame = frame_rx.recv() => {
                match maybe_frame {
                    Some(Ok(Frame::ResumeAck { file_index: ack_idx, offset })) if ack_idx == file_index => {
                        return HandshakeAttempt::Success {
                            write_half,
                            frame_rx,
                            reader_handle,
                            resume_offset: offset,
                        };
                    }
                    Some(Ok(Frame::Reject { reason, .. })) => {
                        reader_handle.abort();
                        return HandshakeAttempt::Fatal(format!("Resume rejected by receiver: {reason}"));
                    }
                    Some(Ok(Frame::Cancel { .. })) => {
                        reader_handle.abort();
                        return HandshakeAttempt::Cancelled;
                    }
                    Some(Ok(_)) => continue,
                    Some(Err(_)) | None => {
                        reader_handle.abort();
                        return HandshakeAttempt::Retry;
                    }
                }
            }
        }
    }
}

// Receiver session engine

enum ActiveReceiveFile {
    None,
    AlreadyCompleted {
        entry: FileManifestEntry,
        verified_hash: [u8; 32],
    },
    Writing {
        entry: FileManifestEntry,
        final_path: PathBuf,
        part_path: PathBuf,
        meta_path: PathBuf,
        file: File,
        hasher: blake3::Hasher,
        offset: u64,
    },
}

impl ActiveReceiveFile {
    fn current_file_info_owned(&self) -> (String, u32, u64) {
        match self {
            ActiveReceiveFile::None => (String::new(), 0, 0),
            ActiveReceiveFile::AlreadyCompleted { entry, .. } => {
                (entry.relative_path.clone(), entry.index, entry.size)
            }
            ActiveReceiveFile::Writing { entry, offset, .. } => {
                (entry.relative_path.clone(), entry.index, *offset)
            }
        }
    }

    async fn flush_and_drop(self) {
        if let ActiveReceiveFile::Writing { mut file, .. } = self {
            let _ = file.flush().await;
            drop(file);
        }
    }

    async fn drop_and_delete_part(self) {
        if let ActiveReceiveFile::Writing {
            file,
            part_path,
            meta_path,
            ..
        } = self
        {
            drop(file);
            let _ = tokio::fs::remove_file(&part_path).await;
            let _ = tokio::fs::remove_file(&meta_path).await;
        }
    }
}

async fn handle_incoming_connection(
    manager: Arc<TransferManager>,
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    sink: Arc<dyn TransferEventSink>,
) {
    let first_frame = match tokio::time::timeout(Duration::from_secs(30), read_frame(&mut stream)).await
    {
        Ok(Ok(frame)) => frame,
        _ => return,
    };

    match first_frame {
        Frame::Offer(offer) => {
            handle_offer_connection(manager, stream, peer_addr, offer, sink).await;
        }
        Frame::ResumeReq {
            session_id,
            file_index,
        } => {
            handle_resume_connection(manager, stream, session_id, file_index, sink).await;
        }
        _ => {}
    }
}

async fn handle_offer_connection(
    manager: Arc<TransferManager>,
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    offer: OfferPayload,
    sink: Arc<dyn TransferEventSink>,
) {
    if Uuid::parse_str(&offer.session_id).is_err() {
        let _ = write_frame(
            &mut stream,
            &Frame::Reject {
                session_id: offer.session_id,
                reason: "Invalid session ID format".to_string(),
            },
        )
        .await;
        return;
    }

    if offer.files.is_empty() || offer.files.len() > MAX_OFFER_FILES {
        let _ = write_frame(
            &mut stream,
            &Frame::Reject {
                session_id: offer.session_id,
                reason: "Offer file count out of allowed range".to_string(),
            },
        )
        .await;
        return;
    }

    let mut seen_indices: HashSet<u32> = HashSet::with_capacity(offer.files.len());
    let mut verified_total_bytes: u64 = 0;
    for f in &offer.files {
        if !seen_indices.insert(f.index) {
            let _ = write_frame(
                &mut stream,
                &Frame::Reject {
                    session_id: offer.session_id,
                    reason: format!("Duplicate file index {}", f.index),
                },
            )
            .await;
            return;
        }
        if let Err(e) = sanitize_relative_path(&f.relative_path) {
            let _ = write_frame(
                &mut stream,
                &Frame::Reject {
                    session_id: offer.session_id,
                    reason: format!("Rejected unsafe path: {e}"),
                },
            )
            .await;
            return;
        }
        match verified_total_bytes.checked_add(f.size) {
            Some(sum) => verified_total_bytes = sum,
            None => {
                let _ = write_frame(
                    &mut stream,
                    &Frame::Reject {
                        session_id: offer.session_id,
                        reason: "Offer total size overflow".to_string(),
                    },
                )
                .await;
                return;
            }
        }
    }

    let session_exists = {
        let sessions = manager.receive_sessions.read().await;
        sessions.contains_key(&offer.session_id)
    };
    if session_exists {
        let _ = write_frame(
            &mut stream,
            &Frame::Reject {
                session_id: offer.session_id,
                reason: "Session ID already active".to_string(),
            },
        )
        .await;
        return;
    }

    let mut offer = offer;
    offer.total_bytes = verified_total_bytes;

    let save_dir = manager.get_receive_dir().await;
    if let Err(e) = tokio::fs::create_dir_all(&save_dir).await {
        let _ = write_frame(
            &mut stream,
            &Frame::Reject {
                session_id: offer.session_id.clone(),
                reason: format!("Receiver directory unavailable: {e}"),
            },
        )
        .await;
        sink.on_error(TransferErrorEvent {
            session_id: offer.session_id,
            direction: "receive".to_string(),
            message: format!("Failed to create receive directory '{}': {e}", save_dir.display()),
        });
        return;
    }

    let auto_accept = manager.get_auto_accept().await;
    let (_ctrl_tx, mut ctrl_rx) = manager.register_control(&offer.session_id).await;

    let (read_half, mut write_half) = stream.into_split();
    let (mut frame_rx, reader_handle) = spawn_frame_reader(read_half, 8);

    // Use the actual TCP peer IP rather than the self-reported payload IP.
    let sender_ip = peer_addr.ip().to_string();

    let first_name = offer
        .files
        .first()
        .map(|f| f.relative_path.as_str())
        .unwrap_or("");
    let total_files = offer.files.len() as u32;

    if !auto_accept {
        let (decision_tx, decision_rx) = oneshot::channel::<bool>();
        let queue_full = {
            let mut pending = manager.pending_offers.write().await;
            if pending.len() >= MAX_PENDING_OFFERS || pending.contains_key(&offer.session_id) {
                true
            } else {
                pending.insert(offer.session_id.clone(), decision_tx);
                false
            }
        };
        if queue_full {
            let _ = write_frame(
                &mut write_half,
                &Frame::Reject {
                    session_id: offer.session_id.clone(),
                    reason: "Too many pending transfer requests".to_string(),
                },
            )
            .await;
            manager.cleanup_control(&offer.session_id).await;
            reader_handle.abort();
            return;
        }

        sink.on_incoming_request(IncomingTransferRequestEvent {
            session_id: offer.session_id.clone(),
            sender_id: offer.sender_id.clone(),
            sender_name: offer.sender_name.clone(),
            sender_ip,
            file_count: offer.files.len(),
            total_bytes: offer.total_bytes,
            files: offer.files.clone(),
        });

        let mut pending_tracker = ProgressTracker::new(
            &offer.session_id,
            "receive",
            &offer.sender_name,
            total_files,
            offer.total_bytes,
        );
        pending_tracker.emit_forced(&sink, first_name, 0, 0, TransferStatus::Pending);

        let mut decision_rx = decision_rx;
        let accepted = loop {
            tokio::select! {
                biased;
                res = &mut decision_rx => break res.unwrap_or(false),
                changed = ctrl_rx.changed() => {
                    if changed.is_err() || *ctrl_rx.borrow_and_update() == ControlState::Cancelled {
                        break false;
                    }
                }
                maybe_frame = frame_rx.recv() => {
                    match maybe_frame {
                        Some(Ok(Frame::Cancel { .. })) | Some(Err(_)) | None => {
                            manager.pending_offers.write().await.remove(&offer.session_id);
                            manager.cleanup_control(&offer.session_id).await;
                            reader_handle.abort();
                            pending_tracker.emit_forced(&sink, first_name, 0, 0, TransferStatus::Cancelled);
                            return;
                        }
                        _ => {}
                    }
                }
            }
        };

        manager.pending_offers.write().await.remove(&offer.session_id);

        if !accepted {
            let _ = write_frame(
                &mut write_half,
                &Frame::Reject {
                    session_id: offer.session_id.clone(),
                    reason: "Rejected by user".to_string(),
                },
            )
            .await;
            manager.cleanup_control(&offer.session_id).await;
            reader_handle.abort();
            pending_tracker.emit_forced(&sink, first_name, 0, 0, TransferStatus::Cancelled);
            return;
        }
    }

    if let Err(e) = write_frame(
        &mut write_half,
        &Frame::Accept {
            session_id: offer.session_id.clone(),
        },
    )
    .await
    {
        manager.cleanup_control(&offer.session_id).await;
        reader_handle.abort();
        sink.on_error(TransferErrorEvent {
            session_id: offer.session_id,
            direction: "receive".to_string(),
            message: format!("Failed to send Accept frame: {e}"),
        });
        return;
    }

    let (gen_tx, gen_rx) = watch::channel(1u64);
    let session_lock = Arc::new(Mutex::new(()));
    let session_guard = Arc::clone(&session_lock).lock_owned().await;

    let meta_arc = Arc::new(Mutex::new(ReceiveSessionMeta {
        session_id: offer.session_id.clone(),
        sender_name: offer.sender_name,
        save_dir,
        files: offer.files,
        total_bytes: offer.total_bytes,
        completed_files: HashMap::new(),
        completed_bytes: 0,
        active_part_path: None,
        active_meta_path: None,
        session_lock,
        gen_tx,
        sink: Arc::clone(&sink),
    }));

    {
        let mut sessions = manager.receive_sessions.write().await;
        sessions.insert(offer.session_id.clone(), Arc::clone(&meta_arc));
    }

    run_receiver_session(
        manager,
        meta_arc,
        session_guard,
        1u64,
        gen_rx,
        write_half,
        frame_rx,
        reader_handle,
        ctrl_rx,
        ActiveReceiveFile::None,
    )
    .await;
}

async fn handle_resume_connection(
    manager: Arc<TransferManager>,
    mut stream: TcpStream,
    session_id: String,
    file_index: u32,
    sink: Arc<dyn TransferEventSink>,
) {
    if Uuid::parse_str(&session_id).is_err() {
        let _ = write_frame(
            &mut stream,
            &Frame::Reject {
                session_id,
                reason: "Invalid session ID format".to_string(),
            },
        )
        .await;
        return;
    }

    // Look up session in memory first, then rate-limited .part.meta lookup on disk
    let meta_arc = {
        let sessions = manager.receive_sessions.read().await;
        sessions.get(&session_id).cloned()
    };

    let meta_arc = match meta_arc {
        Some(m) => m,
        None => {
            let allow_disk_scan = {
                let mut last_scan = manager.last_disk_scan.lock().await;
                let now = Instant::now();
                match *last_scan {
                    Some(prev) if now.duration_since(prev) < DISK_SCAN_COOLDOWN => false,
                    _ => {
                        *last_scan = Some(now);
                        true
                    }
                }
            };
            let disk_meta = if allow_disk_scan {
                let receive_dir = manager.get_receive_dir().await;
                let sid = session_id.clone();
                let dir_clone = receive_dir.clone();
                tokio::task::spawn_blocking(move || {
                    find_part_metadata_on_disk(&dir_clone, &sid, file_index)
                })
                .await
                .ok()
                .flatten()
                .map(|m| (receive_dir, m))
            } else {
                None
            };

            match disk_meta {
                Some((receive_dir, part_meta)) => {
                    let entry = FileManifestEntry {
                        index: part_meta.file_index,
                        relative_path: part_meta.relative_path,
                        size: part_meta.total_size,
                        modified_unix: part_meta.modified_unix,
                    };
                    let (gen_tx, _) = watch::channel(0u64);
                    let recovered = Arc::new(Mutex::new(ReceiveSessionMeta {
                        session_id: session_id.clone(),
                        sender_name: "Peer".to_string(),
                        save_dir: receive_dir,
                        files: vec![entry],
                        total_bytes: part_meta.total_size,
                        completed_files: HashMap::new(),
                        completed_bytes: 0,
                        active_part_path: None,
                        active_meta_path: None,
                        session_lock: Arc::new(Mutex::new(())),
                        gen_tx,
                        sink: Arc::clone(&sink),
                    }));
                    let mut sessions = manager.receive_sessions.write().await;
                    sessions.insert(session_id.clone(), Arc::clone(&recovered));
                    recovered
                }
                None => {
                    let _ = write_frame(
                        &mut stream,
                        &Frame::Reject {
                            session_id,
                            reason: "Transfer session not found on receiver".to_string(),
                        },
                    )
                    .await;
                    return;
                }
            }
        }
    };

    let ctrl_rx = manager.subscribe_control(&session_id).await;
    if *ctrl_rx.borrow() == ControlState::Cancelled {
        let _ = write_frame(
            &mut stream,
            &Frame::Cancel {
                session_id,
                reason: "Transfer was cancelled".to_string(),
            },
        )
        .await;
        return;
    }

    // Preempt any stale connection for this session before taking the file lock
    let (my_gen, gen_rx, session_lock, save_dir, entry_opt, already_done_hash) = {
        let meta = meta_arc.lock().await;
        let next_gen = *meta.gen_tx.borrow() + 1;
        meta.gen_tx.send_replace(next_gen);
        let gen_rx = meta.gen_tx.subscribe();
        let entry = meta.files.iter().find(|f| f.index == file_index).cloned();
        let done_hash = meta.completed_files.get(&file_index).copied();
        (
            next_gen,
            gen_rx,
            Arc::clone(&meta.session_lock),
            meta.save_dir.clone(),
            entry,
            done_hash,
        )
    };

    let entry = match entry_opt {
        Some(e) => e,
        None => {
            let _ = write_frame(
                &mut stream,
                &Frame::Reject {
                    session_id,
                    reason: format!("Unknown file_index {file_index} for resume"),
                },
            )
            .await;
            return;
        }
    };

    let session_guard = session_lock.lock_owned().await;

    // Verify we were not superseded while waiting for session_lock
    {
        let meta = meta_arc.lock().await;
        if *meta.gen_tx.borrow() != my_gen {
            return;
        }
    }

    // Truncate .part to the last full chunk boundary and rebuild the BLAKE3 state
    let (active_file, resume_offset) = if let Some(verified_hash) = already_done_hash {
        let offset = entry.size;
        (
            ActiveReceiveFile::AlreadyCompleted {
                entry,
                verified_hash,
            },
            offset,
        )
    } else {
        let rel_path = match sanitize_relative_path(&entry.relative_path) {
            Ok(p) => p,
            Err(e) => {
                let _ = write_frame(
                    &mut stream,
                    &Frame::Reject {
                        session_id,
                        reason: format!("Unsafe relative path: {e}"),
                    },
                )
                .await;
                return;
            }
        };

        let final_path = save_dir.join(&rel_path);
        if let Some(parent) = final_path.parent() {
            if let Err(e) = tokio::fs::create_dir_all(parent).await {
                let _ = write_frame(
                    &mut stream,
                    &Frame::Reject {
                        session_id,
                        reason: format!("Failed to create directory: {e}"),
                    },
                )
                .await;
                return;
            }
        }

        let part_path = part_file_path(&final_path);
        let meta_path = part_meta_path(&final_path);

        let mut part_file = match OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(&part_path)
            .await
        {
            Ok(f) => f,
            Err(e) => {
                let _ = write_frame(
                    &mut stream,
                    &Frame::Reject {
                        session_id,
                        reason: format!("Failed to open .part file: {e}"),
                    },
                )
                .await;
                return;
            }
        };

        let current_len = part_file
            .metadata()
            .await
            .map(|m| m.len())
            .unwrap_or(0);
        let clamped_len = current_len.min(entry.size);
        let offset = (clamped_len / CHUNK_SIZE as u64) * (CHUNK_SIZE as u64);

        if let Err(e) = part_file.set_len(offset).await {
            let _ = write_frame(
                &mut stream,
                &Frame::Reject {
                    session_id,
                    reason: format!("Failed to truncate .part file: {e}"),
                },
            )
            .await;
            return;
        }

        let mut hash_buf = vec![0u8; CHUNK_SIZE];
        let hasher = match hash_file_prefix(&mut part_file, offset, &mut hash_buf).await {
            Ok(h) => h,
            Err(e) => {
                let _ = write_frame(
                    &mut stream,
                    &Frame::Reject {
                        session_id,
                        reason: format!("Failed to re-hash .part file: {e}"),
                    },
                )
                .await;
                return;
            }
        };

        let part_metadata = PartMetadata {
            session_id: session_id.clone(),
            file_index: entry.index,
            relative_path: entry.relative_path.clone(),
            total_size: entry.size,
            modified_unix: entry.modified_unix,
            chunk_size: CHUNK_SIZE,
        };
        let _ = write_part_metadata(&meta_path, &part_metadata).await;

        {
            let mut meta = meta_arc.lock().await;
            meta.active_part_path = Some(part_path.clone());
            meta.active_meta_path = Some(meta_path.clone());
        }

        (
            ActiveReceiveFile::Writing {
                entry,
                final_path,
                part_path,
                meta_path,
                file: part_file,
                hasher,
                offset,
            },
            offset,
        )
    };

    // Acknowledge resume offset and re-enter the receive loop
    let (read_half, mut write_half) = stream.into_split();
    let (frame_rx, reader_handle) = spawn_frame_reader(read_half, 8);

    if write_frame(
        &mut write_half,
        &Frame::ResumeAck {
            file_index,
            offset: resume_offset,
        },
    )
    .await
    .is_err()
    {
        reader_handle.abort();
        active_file.flush_and_drop().await;
        return;
    }

    run_receiver_session(
        manager,
        meta_arc,
        session_guard,
        my_gen,
        gen_rx,
        write_half,
        frame_rx,
        reader_handle,
        ctrl_rx,
        active_file,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn run_receiver_session(
    manager: Arc<TransferManager>,
    meta_arc: Arc<Mutex<ReceiveSessionMeta>>,
    _session_guard: OwnedMutexGuard<()>,
    my_gen: u64,
    mut gen_rx: watch::Receiver<u64>,
    mut write_half: OwnedWriteHalf,
    mut frame_rx: mpsc::Receiver<Result<Frame, ProtocolError>>,
    reader_handle: tokio::task::JoinHandle<()>,
    mut ctrl_rx: watch::Receiver<ControlState>,
    mut active: ActiveReceiveFile,
) {
    let (session_id, sender_name, save_dir, files_map, total_files, total_bytes, mut completed_bytes, sink) = {
        let meta = meta_arc.lock().await;
        let map: HashMap<u32, FileManifestEntry> =
            meta.files.iter().map(|f| (f.index, f.clone())).collect();
        (
            meta.session_id.clone(),
            meta.sender_name.clone(),
            meta.save_dir.clone(),
            map,
            meta.files.len() as u32,
            meta.total_bytes,
            meta.completed_bytes,
            Arc::clone(&meta.sink),
        )
    };

    let mut progress =
        ProgressTracker::new(&session_id, "receive", &sender_name, total_files, total_bytes);
    let mut remote_paused = false;

    if !matches!(active, ActiveReceiveFile::None) {
        let (fname, fidx, foff) = active.current_file_info_owned();
        progress.emit_forced(
            &sink,
            &fname,
            fidx,
            completed_bytes.saturating_add(foff),
            TransferStatus::Transferring,
        );
    }

    loop {
        if *gen_rx.borrow_and_update() != my_gen {
            active.flush_and_drop().await;
            reader_handle.abort();
            return;
        }

        tokio::select! {
            biased;
            gen_changed = gen_rx.changed() => {
                if gen_changed.is_err() || *gen_rx.borrow_and_update() != my_gen {
                    active.flush_and_drop().await;
                    reader_handle.abort();
                    return;
                }
            }
            ctrl_changed = ctrl_rx.changed() => {
                if ctrl_changed.is_err() {
                    active.drop_and_delete_part().await;
                    reader_handle.abort();
                    manager.cleanup_receive_session(&session_id).await;
                    return;
                }
                let state = *ctrl_rx.borrow_and_update();
                match state {
                    ControlState::Paused => {
                        let (fname, fidx, foff) = active.current_file_info_owned();
                        if write_frame(&mut write_half, &Frame::Pause {
                            session_id: session_id.clone(),
                        }).await.is_err() {
                            active.flush_and_drop().await;
                            reader_handle.abort();
                            progress.reset_speed_window();
                            progress.emit_forced(
                                &sink,
                                &fname,
                                fidx,
                                completed_bytes.saturating_add(foff),
                                TransferStatus::Reconnecting,
                            );
                            return;
                        }
                        progress.reset_speed_window();
                        progress.emit_forced(
                            &sink,
                            &fname,
                            fidx,
                            completed_bytes.saturating_add(foff),
                            TransferStatus::Paused,
                        );
                    }
                    ControlState::Running => {
                        let (fname, fidx, foff) = active.current_file_info_owned();
                        if write_frame(&mut write_half, &Frame::ResumeAck {
                            file_index: fidx,
                            offset: foff,
                        }).await.is_err() {
                            active.flush_and_drop().await;
                            reader_handle.abort();
                            progress.reset_speed_window();
                            progress.emit_forced(
                                &sink,
                                &fname,
                                fidx,
                                completed_bytes.saturating_add(foff),
                                TransferStatus::Reconnecting,
                            );
                            return;
                        }
                        progress.reset_speed_window();
                        if !remote_paused {
                            progress.emit_forced(
                                &sink,
                                &fname,
                                fidx,
                                completed_bytes.saturating_add(foff),
                                TransferStatus::Transferring,
                            );
                        }
                    }
                    ControlState::Cancelled => {
                        let _ = write_frame(&mut write_half, &Frame::Cancel {
                            session_id: session_id.clone(),
                            reason: "Cancelled by receiver".to_string(),
                        }).await;
                        let (fname, fidx, foff) = active.current_file_info_owned();
                        active.drop_and_delete_part().await;
                        {
                            let mut meta = meta_arc.lock().await;
                            meta.active_part_path = None;
                            meta.active_meta_path = None;
                        }
                        reader_handle.abort();
                        progress.emit_forced(
                            &sink,
                            &fname,
                            fidx,
                            completed_bytes.saturating_add(foff),
                            TransferStatus::Cancelled,
                        );
                        manager.cleanup_receive_session(&session_id).await;
                        return;
                    }
                }
            }
            maybe_frame = frame_rx.recv() => {
                match maybe_frame {
                    Some(Ok(Frame::FileStart { file_index, relative_path, total_size })) => {
                        active.flush_and_drop().await;
                        active = ActiveReceiveFile::None;

                        // Strictly enforce the approved Offer manifest (never accept unapproved files).
                        let entry = match files_map.get(&file_index).cloned() {
                            Some(e) if e.relative_path == relative_path && e.size == total_size => e,
                            Some(_) => {
                                let msg = format!(
                                    "FileStart metadata mismatch against approved manifest for index {file_index}"
                                );
                                let _ = write_frame(&mut write_half, &Frame::VerifyErr {
                                    file_index,
                                    message: msg.clone(),
                                }).await;
                                reader_handle.abort();
                                progress.emit_forced(&sink, &relative_path, file_index, completed_bytes, TransferStatus::Error);
                                sink.on_error(TransferErrorEvent {
                                    session_id: session_id.clone(),
                                    direction: "receive".to_string(),
                                    message: msg,
                                });
                                manager.cleanup_receive_session(&session_id).await;
                                return;
                            }
                            None => {
                                let msg = format!(
                                    "Rejected unapproved file index {file_index} ('{relative_path}')"
                                );
                                let _ = write_frame(&mut write_half, &Frame::VerifyErr {
                                    file_index,
                                    message: msg.clone(),
                                }).await;
                                reader_handle.abort();
                                progress.emit_forced(&sink, &relative_path, file_index, completed_bytes, TransferStatus::Error);
                                sink.on_error(TransferErrorEvent {
                                    session_id: session_id.clone(),
                                    direction: "receive".to_string(),
                                    message: msg,
                                });
                                manager.cleanup_receive_session(&session_id).await;
                                return;
                            }
                        };

                        let already_done = {
                            let meta = meta_arc.lock().await;
                            meta.completed_files.contains_key(&file_index)
                        };
                        if already_done {
                            let msg = format!("Duplicate FileStart for already-completed index {file_index}");
                            let _ = write_frame(&mut write_half, &Frame::VerifyErr {
                                file_index,
                                message: msg.clone(),
                            }).await;
                            reader_handle.abort();
                            progress.emit_forced(&sink, &entry.relative_path, file_index, completed_bytes, TransferStatus::Error);
                            sink.on_error(TransferErrorEvent {
                                session_id: session_id.clone(),
                                direction: "receive".to_string(),
                                message: msg,
                            });
                            manager.cleanup_receive_session(&session_id).await;
                            return;
                        }

                        let sanitized = match sanitize_relative_path(&entry.relative_path) {
                            Ok(p) => p,
                            Err(e) => {
                                let msg = format!("Unsafe relative path '{}': {e}", entry.relative_path);
                                let _ = write_frame(&mut write_half, &Frame::VerifyErr {
                                    file_index,
                                    message: msg.clone(),
                                }).await;
                                reader_handle.abort();
                                progress.emit_forced(&sink, &entry.relative_path, file_index, completed_bytes, TransferStatus::Error);
                                sink.on_error(TransferErrorEvent {
                                    session_id: session_id.clone(),
                                    direction: "receive".to_string(),
                                    message: msg,
                                });
                                manager.cleanup_receive_session(&session_id).await;
                                return;
                            }
                        };

                        let final_path = save_dir.join(&sanitized);
                        if let Some(parent) = final_path.parent() {
                            if let Err(e) = tokio::fs::create_dir_all(parent).await {
                                let msg = format!("Failed to create folder '{}': {e}", parent.display());
                                let _ = write_frame(&mut write_half, &Frame::VerifyErr {
                                    file_index,
                                    message: msg.clone(),
                                }).await;
                                reader_handle.abort();
                                progress.emit_forced(&sink, &entry.relative_path, file_index, completed_bytes, TransferStatus::Error);
                                sink.on_error(TransferErrorEvent {
                                    session_id: session_id.clone(),
                                    direction: "receive".to_string(),
                                    message: msg,
                                });
                                manager.cleanup_receive_session(&session_id).await;
                                return;
                            }
                        }

                        let part_path = part_file_path(&final_path);
                        let meta_path = part_meta_path(&final_path);

                        let part_file = match OpenOptions::new()
                            .read(true)
                            .write(true)
                            .create(true)
                            .truncate(true)
                            .open(&part_path)
                            .await
                        {
                            Ok(f) => f,
                            Err(e) => {
                                let msg = format!("Failed to create '{}': {e}", part_path.display());
                                let _ = write_frame(&mut write_half, &Frame::VerifyErr {
                                    file_index,
                                    message: msg.clone(),
                                }).await;
                                reader_handle.abort();
                                progress.emit_forced(&sink, &entry.relative_path, file_index, completed_bytes, TransferStatus::Error);
                                sink.on_error(TransferErrorEvent {
                                    session_id: session_id.clone(),
                                    direction: "receive".to_string(),
                                    message: msg,
                                });
                                manager.cleanup_receive_session(&session_id).await;
                                return;
                            }
                        };

                        let part_metadata = PartMetadata {
                            session_id: session_id.clone(),
                            file_index: entry.index,
                            relative_path: entry.relative_path.clone(),
                            total_size: entry.size,
                            modified_unix: entry.modified_unix,
                            chunk_size: CHUNK_SIZE,
                        };
                        if let Err(e) = write_part_metadata(&meta_path, &part_metadata).await {
                            drop(part_file);
                            let _ = tokio::fs::remove_file(&part_path).await;
                            let msg = format!("Failed to write .part.meta: {e}");
                            let _ = write_frame(&mut write_half, &Frame::VerifyErr {
                                file_index,
                                message: msg.clone(),
                            }).await;
                            reader_handle.abort();
                            progress.emit_forced(&sink, &entry.relative_path, file_index, completed_bytes, TransferStatus::Error);
                            sink.on_error(TransferErrorEvent {
                                session_id: session_id.clone(),
                                direction: "receive".to_string(),
                                message: msg,
                            });
                            manager.cleanup_receive_session(&session_id).await;
                            return;
                        }

                        {
                            let mut meta = meta_arc.lock().await;
                            meta.active_part_path = Some(part_path.clone());
                            meta.active_meta_path = Some(meta_path.clone());
                        }

                        if remote_paused {
                            remote_paused = false;
                            progress.reset_speed_window();
                        }

                        progress.emit_forced(
                            &sink,
                            &entry.relative_path,
                            entry.index,
                            completed_bytes,
                            TransferStatus::Transferring,
                        );

                        active = ActiveReceiveFile::Writing {
                            entry,
                            final_path,
                            part_path,
                            meta_path,
                            file: part_file,
                            hasher: blake3::Hasher::new(),
                            offset: 0,
                        };
                    }
                    Some(Ok(Frame::Chunk { offset, payload })) => {
                        let chunk_err: Option<(String, u32, String)> = match &mut active {
                            ActiveReceiveFile::Writing {
                                entry,
                                file,
                                hasher,
                                offset: cur_offset,
                                ..
                            } => {
                                if offset != *cur_offset {
                                    Some((
                                        format!(
                                            "Chunk offset mismatch for '{}': expected {}, got {}",
                                            entry.relative_path, *cur_offset, offset
                                        ),
                                        entry.index,
                                        entry.relative_path.clone(),
                                    ))
                                } else {
                                    let new_end = offset.saturating_add(payload.len() as u64);
                                    if new_end > entry.size {
                                        Some((
                                            format!(
                                                "Received bytes exceed declared file size for '{}'",
                                                entry.relative_path
                                            ),
                                            entry.index,
                                            entry.relative_path.clone(),
                                        ))
                                    } else if let Err(e) = file.write_all(&payload).await {
                                        Some((
                                            format!(
                                                "Disk write error for '{}': {e}",
                                                entry.relative_path
                                            ),
                                            entry.index,
                                            entry.relative_path.clone(),
                                        ))
                                    } else {
                                        hasher.update(&payload);
                                        *cur_offset = new_end;

                                        if remote_paused {
                                            remote_paused = false;
                                            progress.reset_speed_window();
                                            progress.emit_forced(
                                                &sink,
                                                &entry.relative_path,
                                                entry.index,
                                                completed_bytes.saturating_add(*cur_offset),
                                                TransferStatus::Transferring,
                                            );
                                        } else {
                                            progress.record_bytes(payload.len() as u64);
                                            if *ctrl_rx.borrow() == ControlState::Running {
                                                progress.maybe_emit(
                                                    &sink,
                                                    &entry.relative_path,
                                                    entry.index,
                                                    completed_bytes.saturating_add(*cur_offset),
                                                    TransferStatus::Transferring,
                                                );
                                            }
                                        }
                                        None
                                    }
                                }
                            }
                            _ => Some((
                                "Received Chunk without active FileStart".to_string(),
                                0,
                                String::new(),
                            )),
                        };

                        if let Some((msg, fidx, fname)) = chunk_err {
                            let _ = write_frame(&mut write_half, &Frame::VerifyErr {
                                file_index: fidx,
                                message: msg.clone(),
                            }).await;
                            active.flush_and_drop().await;
                            reader_handle.abort();
                            progress.emit_forced(&sink, &fname, fidx, completed_bytes, TransferStatus::Error);
                            sink.on_error(TransferErrorEvent {
                                session_id: session_id.clone(),
                                direction: "receive".to_string(),
                                message: msg,
                            });
                            manager.cleanup_receive_session(&session_id).await;
                            return;
                        }
                    }
                    Some(Ok(Frame::FileEnd { file_index, blake3_hash })) => {
                        let current = std::mem::replace(&mut active, ActiveReceiveFile::None);
                        match current {
                            ActiveReceiveFile::AlreadyCompleted { entry, verified_hash } => {
                                if entry.index != file_index || verified_hash != blake3_hash {
                                    let msg = format!(
                                        "BLAKE3 hash mismatch on resumed file '{}'",
                                        entry.relative_path
                                    );
                                    let _ = write_frame(&mut write_half, &Frame::VerifyErr {
                                        file_index,
                                        message: msg.clone(),
                                    }).await;
                                    reader_handle.abort();
                                    progress.emit_forced(&sink, &entry.relative_path, file_index, completed_bytes, TransferStatus::Error);
                                    sink.on_error(TransferErrorEvent {
                                        session_id: session_id.clone(),
                                        direction: "receive".to_string(),
                                        message: msg,
                                    });
                                    manager.cleanup_receive_session(&session_id).await;
                                    return;
                                }

                                if write_frame(&mut write_half, &Frame::VerifyOk { file_index }).await.is_err() {
                                    reader_handle.abort();
                                    progress.reset_speed_window();
                                    progress.emit_forced(&sink, &entry.relative_path, file_index, completed_bytes, TransferStatus::Reconnecting);
                                    return;
                                }

                                let all_done = {
                                    let meta = meta_arc.lock().await;
                                    meta.completed_files.len() >= meta.files.len()
                                };
                                if all_done {
                                    reader_handle.abort();
                                    progress.emit_forced(&sink, &entry.relative_path, file_index, total_bytes, TransferStatus::Completed);
                                    sink.on_completed(TransferCompletedEvent {
                                        session_id: session_id.clone(),
                                        direction: "receive".to_string(),
                                        peer_name: sender_name.clone(),
                                        file_count: total_files as usize,
                                        total_bytes,
                                        save_dir: Some(save_dir.to_string_lossy().to_string()),
                                    });
                                    manager.cleanup_receive_session(&session_id).await;
                                    return;
                                }
                            }
                            ActiveReceiveFile::Writing {
                                entry,
                                final_path,
                                part_path,
                                meta_path,
                                mut file,
                                hasher,
                                offset,
                            } => {
                                if entry.index != file_index || offset != entry.size {
                                    drop(file);
                                    let msg = format!(
                                        "Incomplete file '{}': received {} of {} bytes",
                                        entry.relative_path, offset, entry.size
                                    );
                                    let _ = write_frame(&mut write_half, &Frame::VerifyErr {
                                        file_index,
                                        message: msg.clone(),
                                    }).await;
                                    reader_handle.abort();
                                    progress.emit_forced(&sink, &entry.relative_path, file_index, completed_bytes, TransferStatus::Error);
                                    sink.on_error(TransferErrorEvent {
                                        session_id: session_id.clone(),
                                        direction: "receive".to_string(),
                                        message: msg,
                                    });
                                    manager.cleanup_receive_session(&session_id).await;
                                    return;
                                }

                                if let Err(e) = file.flush().await {
                                    drop(file);
                                    let msg = format!("Failed to flush '{}': {e}", part_path.display());
                                    let _ = write_frame(&mut write_half, &Frame::VerifyErr {
                                        file_index,
                                        message: msg.clone(),
                                    }).await;
                                    reader_handle.abort();
                                    progress.emit_forced(&sink, &entry.relative_path, file_index, completed_bytes, TransferStatus::Error);
                                    sink.on_error(TransferErrorEvent {
                                        session_id: session_id.clone(),
                                        direction: "receive".to_string(),
                                        message: msg,
                                    });
                                    manager.cleanup_receive_session(&session_id).await;
                                    return;
                                }

                                if let Err(e) = file.sync_all().await {
                                    drop(file);
                                    let msg = format!("Failed to sync '{}': {e}", part_path.display());
                                    let _ = write_frame(&mut write_half, &Frame::VerifyErr {
                                        file_index,
                                        message: msg.clone(),
                                    }).await;
                                    reader_handle.abort();
                                    progress.emit_forced(&sink, &entry.relative_path, file_index, completed_bytes, TransferStatus::Error);
                                    sink.on_error(TransferErrorEvent {
                                        session_id: session_id.clone(),
                                        direction: "receive".to_string(),
                                        message: msg,
                                    });
                                    manager.cleanup_receive_session(&session_id).await;
                                    return;
                                }

                                // Drop handle BEFORE rename (critical on Windows)
                                drop(file);

                                let computed: [u8; 32] = *hasher.finalize().as_bytes();
                                if computed != blake3_hash {
                                    // Anti-corruption: NEVER rename .part on mismatch
                                    let msg = format!(
                                        "BLAKE3 checksum mismatch for '{}'",
                                        entry.relative_path
                                    );
                                    let _ = write_frame(&mut write_half, &Frame::VerifyErr {
                                        file_index,
                                        message: msg.clone(),
                                    }).await;
                                    reader_handle.abort();
                                    progress.emit_forced(&sink, &entry.relative_path, file_index, completed_bytes, TransferStatus::Error);
                                    sink.on_error(TransferErrorEvent {
                                        session_id: session_id.clone(),
                                        direction: "receive".to_string(),
                                        message: msg,
                                    });
                                    manager.cleanup_receive_session(&session_id).await;
                                    return;
                                }

                                // Never silently overwrite existing files; pick a unique name if target already exists.
                                let dest_path = resolve_non_colliding_path(&final_path).await;
                                if let Err(e) = tokio::fs::rename(&part_path, &dest_path).await {
                                    let msg = format!(
                                        "Failed to finalize '{}' -> '{}': {e}",
                                        part_path.display(),
                                        dest_path.display()
                                    );
                                    let _ = write_frame(&mut write_half, &Frame::VerifyErr {
                                        file_index,
                                        message: msg.clone(),
                                    }).await;
                                    reader_handle.abort();
                                    progress.emit_forced(&sink, &entry.relative_path, file_index, completed_bytes, TransferStatus::Error);
                                    sink.on_error(TransferErrorEvent {
                                        session_id: session_id.clone(),
                                        direction: "receive".to_string(),
                                        message: msg,
                                    });
                                    manager.cleanup_receive_session(&session_id).await;
                                    return;
                                }
                                let _ = tokio::fs::remove_file(&meta_path).await;

                                let all_done = {
                                    let mut meta = meta_arc.lock().await;
                                    meta.completed_files.insert(file_index, computed);
                                    meta.completed_bytes =
                                        meta.completed_bytes.saturating_add(entry.size);
                                    meta.active_part_path = None;
                                    meta.active_meta_path = None;
                                    completed_bytes = meta.completed_bytes;
                                    meta.completed_files.len() >= meta.files.len()
                                };

                                if write_frame(&mut write_half, &Frame::VerifyOk { file_index }).await.is_err() {
                                    if all_done {
                                        reader_handle.abort();
                                        progress.emit_forced(&sink, &entry.relative_path, file_index, total_bytes, TransferStatus::Completed);
                                        sink.on_completed(TransferCompletedEvent {
                                            session_id: session_id.clone(),
                                            direction: "receive".to_string(),
                                            peer_name: sender_name.clone(),
                                            file_count: total_files as usize,
                                            total_bytes,
                                            save_dir: Some(save_dir.to_string_lossy().to_string()),
                                        });
                                        // Retain session briefly so a reconnecting sender can still obtain final VerifyOk
                                        let mgr_cleanup = Arc::clone(&manager);
                                        let sid_cleanup = session_id.clone();
                                        tokio::spawn(async move {
                                            tokio::time::sleep(Duration::from_secs(60)).await;
                                            mgr_cleanup.cleanup_receive_session(&sid_cleanup).await;
                                        });
                                        return;
                                    }
                                    reader_handle.abort();
                                    progress.reset_speed_window();
                                    progress.emit_forced(&sink, &entry.relative_path, file_index, completed_bytes, TransferStatus::Reconnecting);
                                    return;
                                }

                                if all_done {
                                    reader_handle.abort();
                                    progress.emit_forced(&sink, &entry.relative_path, file_index, total_bytes, TransferStatus::Completed);
                                    sink.on_completed(TransferCompletedEvent {
                                        session_id: session_id.clone(),
                                        direction: "receive".to_string(),
                                        peer_name: sender_name.clone(),
                                        file_count: total_files as usize,
                                        total_bytes,
                                        save_dir: Some(save_dir.to_string_lossy().to_string()),
                                    });
                                    manager.cleanup_receive_session(&session_id).await;
                                    return;
                                } else {
                                    progress.emit_forced(
                                        &sink,
                                        &entry.relative_path,
                                        file_index,
                                        completed_bytes,
                                        TransferStatus::Transferring,
                                    );
                                }
                            }
                            ActiveReceiveFile::None => {
                                let msg = "Received FileEnd without active FileStart".to_string();
                                let _ = write_frame(&mut write_half, &Frame::VerifyErr {
                                    file_index,
                                    message: msg.clone(),
                                }).await;
                                reader_handle.abort();
                                progress.emit_forced(&sink, "", file_index, completed_bytes, TransferStatus::Error);
                                sink.on_error(TransferErrorEvent {
                                    session_id: session_id.clone(),
                                    direction: "receive".to_string(),
                                    message: msg,
                                });
                                manager.cleanup_receive_session(&session_id).await;
                                return;
                            }
                        }
                    }
                    Some(Ok(Frame::Pause { .. })) => {
                        remote_paused = true;
                        progress.reset_speed_window();
                        let (fname, fidx, foff) = active.current_file_info_owned();
                        progress.emit_forced(
                            &sink,
                            &fname,
                            fidx,
                            completed_bytes.saturating_add(foff),
                            TransferStatus::Paused,
                        );
                    }
                    Some(Ok(Frame::Cancel { .. })) => {
                        let (fname, fidx, foff) = active.current_file_info_owned();
                        active.drop_and_delete_part().await;
                        {
                            let mut meta = meta_arc.lock().await;
                            meta.active_part_path = None;
                            meta.active_meta_path = None;
                        }
                        reader_handle.abort();
                        progress.emit_forced(
                            &sink,
                            &fname,
                            fidx,
                            completed_bytes.saturating_add(foff),
                            TransferStatus::Cancelled,
                        );
                        manager.cleanup_receive_session(&session_id).await;
                        return;
                    }
                    Some(Ok(_)) => {
                        // Ignore unexpected non-fatal frames
                    }
                    Some(Err(_)) | None => {
                        // Mid-transfer disconnect: NEVER delete .part or .part.meta!
                        // Keep session in receive_sessions registry and emit Reconnecting.
                        let (fname, fidx, foff) = active.current_file_info_owned();
                        active.flush_and_drop().await;
                        reader_handle.abort();
                        progress.reset_speed_window();
                        progress.emit_forced(
                            &sink,
                            &fname,
                            fidx,
                            completed_bytes.saturating_add(foff),
                            TransferStatus::Reconnecting,
                        );
                        return;
                    }
                }
            }
        }
    }
}
