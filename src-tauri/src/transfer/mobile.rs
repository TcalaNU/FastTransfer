//! HTTP/1.1 LAN Mobile Portal for QR-authenticated browser file sharing & uploads.
//!
//! FastTransfer v3 — by TcalaNU (https://github.com/TcalaNU)

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::io::{ErrorKind, SeekFrom};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use http::{header, HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::{Body, Frame as HttpFrame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use serde::{Deserialize, Serialize};
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufWriter, Take};
use tokio::sync::{watch, Mutex, Notify, RwLock, Semaphore};
use tokio_util::io::poll_read_buf;
use uuid::Uuid;

use crate::crypto::{constant_time_eq_bytes, generate_qr_svg_data_url, random_token_hex_bytes};
use crate::discovery::{
    detect_local_ip, is_ip_on_local_lan, list_usable_lan_interfaces, now_unix_secs,
    LanInterfaceInfo,
};
use crate::protocol::{
    sanitize_display_name, sanitize_relative_path, sanitize_text_message, FileManifestEntry,
    CHUNK_SIZE, MAX_TEXT_FRAME_PAYLOAD,
};

use super::fs_ops;
use super::{
    ProgressTracker, TransferCompletedEvent, TransferErrorEvent, TransferEventSink,
    TransferManager, TransferStatus, IDLE_READ_TIMEOUT,
};

pub const DEFAULT_MOBILE_PORT: u16 = 45890;

const MAX_MOBILE_CONNECTIONS: usize = 32;
const MAX_MOBILE_CONNS_PER_IP: usize = 8;
const MAX_MOBILE_CLIENTS: usize = 64;
const MAX_UPLOAD_BATCHES: usize = 128;
const MAX_BATCH_FILES: usize = 10_000;
const MAX_AUTH_BODY_BYTES: usize = 16 * 1024;
const MAX_BATCH_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_AUTH_RATE_LIMIT_IPS: usize = 1024;
const AUTH_MAX_FAILED_ATTEMPTS: u32 = 5;
const AUTH_LOCKOUT_SECS: u64 = 60;
const STOP_DRAIN_TIMEOUT_MS: u64 = 1500;
const HEADER_READ_TIMEOUT_SECS: u64 = 15;
const TINY_RANGE_PROBE_LIMIT: u64 = 4096;
pub const MAX_MOBILE_TEXT_MSGS: usize = 200;
const TEXT_RATE_WINDOW_SHORT_SECS: u64 = 5;
const TEXT_RATE_MAX_SHORT: usize = 10;
const TEXT_RATE_WINDOW_LONG_SECS: u64 = 60;
const TEXT_RATE_MAX_LONG: usize = 60;

const MOBILE_PORTAL_HTML: &str = include_str!("../mobile_portal.html");
const PORTAL_CSP: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";
const SESSION_COOKIE_NAME: &str = "ft_mob_sess";

const RFC5987_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

type RespBody = BoxBody<Bytes, std::io::Error>;
type MobileTextHandler = Arc<dyn Fn(MobileIncomingText) + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MobileClientStatus {
    Pending,
    Approved,
    Rejected,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MobileClientInfo {
    pub client_id: String,
    pub peer_ip: String,
    pub device_label: String,
    pub status: MobileClientStatus,
    pub requested_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MobileSharedItemView {
    pub index: u32,
    pub name: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MobileUploadFilePreview {
    pub name: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MobileUploadBatchRequest {
    pub batch_id: String,
    pub client_id: String,
    pub peer_ip: String,
    pub device_label: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub files: Vec<MobileUploadFilePreview>,
    pub status: MobileClientStatus,
}

#[derive(Debug, Clone, Serialize)]
pub struct MobilePortalStatusSnapshot {
    pub active: bool,
    pub port: u16,
    pub selected_ip: String,
    pub url: String,
    pub qr_data_url: String,
    pub auto_accept_uploads: bool,
    pub interfaces: Vec<LanInterfaceInfo>,
    pub shared_files: Vec<MobileSharedItemView>,
    pub shared_total_bytes: u64,
    pub clients: Vec<MobileClientInfo>,
    pub pending_upload_batches: Vec<MobileUploadBatchRequest>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MobileTextMessage {
    pub seq: u64,
    pub id: String,
    pub direction: String, // "from_pc" | "from_phone"
    pub text: String,
    pub sent_at_unix: u64,
}

#[derive(Debug, Clone)]
pub struct MobileIncomingText {
    pub client_id: String,
    pub peer_ip: String,
    pub device_label: String,
    pub message_id: String,
    pub text: String,
    pub sent_at_unix: u64,
}

#[derive(Clone, Default)]
struct TextRateLimiter {
    timestamps: VecDeque<Instant>,
}

impl TextRateLimiter {
    fn check_and_record(&mut self, now: Instant) -> Result<(), ()> {
        let long_window = Duration::from_secs(TEXT_RATE_WINDOW_LONG_SECS);
        while let Some(&front) = self.timestamps.front() {
            if now.duration_since(front) >= long_window {
                self.timestamps.pop_front();
            } else {
                break;
            }
        }
        if self.timestamps.len() >= TEXT_RATE_MAX_LONG {
            return Err(());
        }
        let short_window = Duration::from_secs(TEXT_RATE_WINDOW_SHORT_SECS);
        let short_count = self
            .timestamps
            .iter()
            .rev()
            .take_while(|&&ts| now.duration_since(ts) < short_window)
            .count();
        if short_count >= TEXT_RATE_MAX_SHORT {
            return Err(());
        }
        self.timestamps.push_back(now);
        Ok(())
    }

    fn clear(&mut self) {
        self.timestamps.clear();
    }
}

#[derive(Clone)]
struct ClientSession {
    info: MobileClientInfo,
    peer_ip_addr: IpAddr,
    session_token: String,
    csrf_token: String,
    text_messages: VecDeque<MobileTextMessage>,
    text_rate_limiter: TextRateLimiter,
}

impl ClientSession {
    fn push_text_message(&mut self, msg: MobileTextMessage) {
        while self.text_messages.len() >= MAX_MOBILE_TEXT_MSGS {
            self.text_messages.pop_front();
        }
        self.text_messages.push_back(msg);
    }
}

#[derive(Clone)]
struct UploadBatchRecord {
    request: MobileUploadBatchRequest,
}

struct AuthRateLimitEntry {
    failures: u32,
    window_started: Instant,
    locked_until: Option<Instant>,
}

struct ActiveTransferEntry {
    client_id: String,
    cancel_tx: watch::Sender<bool>,
}

struct ActiveTaskGuard {
    active_tasks: Arc<AtomicUsize>,
    idle_notify: Arc<Notify>,
}

impl ActiveTaskGuard {
    fn new(active_tasks: Arc<AtomicUsize>, idle_notify: Arc<Notify>) -> Self {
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

struct IpConnPermit {
    per_ip: Arc<StdMutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl Drop for IpConnPermit {
    fn drop(&mut self) {
        let mut guard = self.per_ip.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = guard.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.remove(&self.ip);
            }
        }
    }
}

struct PortalState {
    active: bool,
    port: u16,
    selected_ip: String,
    qr_token: String,
    url: String,
    qr_data_url: String,
    auto_accept_uploads: bool,
    interfaces: Vec<LanInterfaceInfo>,
    shared_files: Vec<(PathBuf, FileManifestEntry)>,
    shared_total_bytes: u64,
    clients: Vec<ClientSession>,
    upload_batches: Vec<UploadBatchRecord>,
    auth_rate_limits: HashMap<IpAddr, AuthRateLimitEntry>,
    next_text_seq: u64,
    stop_tx: Option<watch::Sender<bool>>,
    accept_handle: Option<tokio::task::JoinHandle<()>>,
}

impl PortalState {
    fn new() -> Self {
        Self {
            active: false,
            port: 0,
            selected_ip: String::new(),
            qr_token: String::new(),
            url: String::new(),
            qr_data_url: String::new(),
            auto_accept_uploads: false,
            interfaces: Vec::new(),
            shared_files: Vec::new(),
            shared_total_bytes: 0,
            clients: Vec::new(),
            upload_batches: Vec::new(),
            auth_rate_limits: HashMap::new(),
            next_text_seq: 0,
            stop_tx: None,
            accept_handle: None,
        }
    }

    fn to_snapshot(&self, interfaces: Vec<LanInterfaceInfo>) -> MobilePortalStatusSnapshot {
        let shared_files = self
            .shared_files
            .iter()
            .map(|(_, entry)| MobileSharedItemView {
                index: entry.index,
                name: entry.relative_path.clone(),
                size: entry.size,
            })
            .collect();
        let clients = self.clients.iter().map(|c| c.info.clone()).collect();
        let pending_upload_batches = self
            .upload_batches
            .iter()
            .filter(|b| b.request.status == MobileClientStatus::Pending)
            .map(|b| b.request.clone())
            .collect();

        MobilePortalStatusSnapshot {
            active: self.active,
            port: self.port,
            selected_ip: self.selected_ip.clone(),
            url: self.url.clone(),
            qr_data_url: self.qr_data_url.clone(),
            auto_accept_uploads: self.auto_accept_uploads,
            interfaces,
            shared_files,
            shared_total_bytes: self.shared_total_bytes,
            clients,
            pending_upload_batches,
        }
    }
}

pub struct MobilePortalManager {
    pc_name: String,
    transfer_manager: Arc<TransferManager>,
    sink: Arc<dyn TransferEventSink>,
    status_cb: Arc<dyn Fn(MobilePortalStatusSnapshot) + Send + Sync>,
    text_cb: StdMutex<Option<MobileTextHandler>>,
    state: RwLock<PortalState>,
    lifecycle_lock: Mutex<()>,
    conn_semaphore: Arc<Semaphore>,
    per_ip_conns: Arc<StdMutex<HashMap<IpAddr, usize>>>,
    active_tasks: Arc<AtomicUsize>,
    idle_notify: Arc<Notify>,
    active_transfers: Arc<StdMutex<HashMap<String, ActiveTransferEntry>>>,
    active_part_paths: Arc<StdMutex<HashMap<String, PathBuf>>>,
}

impl MobilePortalManager {
    pub fn new(
        pc_name: String,
        transfer_manager: Arc<TransferManager>,
        sink: Arc<dyn TransferEventSink>,
        status_cb: Arc<dyn Fn(MobilePortalStatusSnapshot) + Send + Sync>,
    ) -> Self {
        let clean_pc_name = sanitize_display_name(&pc_name, "FastTransfer-PC", 64);
        Self {
            pc_name: clean_pc_name,
            transfer_manager,
            sink,
            status_cb,
            text_cb: StdMutex::new(None),
            state: RwLock::new(PortalState::new()),
            lifecycle_lock: Mutex::new(()),
            conn_semaphore: Arc::new(Semaphore::new(MAX_MOBILE_CONNECTIONS)),
            per_ip_conns: Arc::new(StdMutex::new(HashMap::new())),
            active_tasks: Arc::new(AtomicUsize::new(0)),
            idle_notify: Arc::new(Notify::new()),
            active_transfers: Arc::new(StdMutex::new(HashMap::new())),
            active_part_paths: Arc::new(StdMutex::new(HashMap::new())),
        }
    }

    pub fn set_text_handler(&self, cb: Arc<dyn Fn(MobileIncomingText) + Send + Sync>) {
        let mut guard = self.text_cb.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(cb);
    }

    fn emit_snapshot(&self, snapshot: &MobilePortalStatusSnapshot) {
        (self.status_cb)(snapshot.clone());
    }

    fn try_acquire_ip_conn(&self, ip: IpAddr) -> Option<IpConnPermit> {
        let mut guard = self
            .per_ip_conns
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let count = guard.entry(ip).or_insert(0);
        if *count >= MAX_MOBILE_CONNS_PER_IP {
            if *count == 0 {
                guard.remove(&ip);
            }
            return None;
        }
        *count += 1;
        drop(guard);
        Some(IpConnPermit {
            per_ip: Arc::clone(&self.per_ip_conns),
            ip,
        })
    }

    fn cancel_transfers_for_client(&self, client_id: &str) {
        let senders: Vec<watch::Sender<bool>> = {
            let guard = self
                .active_transfers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard
                .values()
                .filter(|entry| entry.client_id == client_id)
                .map(|entry| entry.cancel_tx.clone())
                .collect()
        };
        for tx in senders {
            let _ = tx.send(true);
        }
    }

    fn cancel_all_active_transfers(&self) {
        let senders: Vec<watch::Sender<bool>> = {
            let guard = self
                .active_transfers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.values().map(|entry| entry.cancel_tx.clone()).collect()
        };
        for tx in senders {
            let _ = tx.send(true);
        }
    }

    pub async fn start(
        self: &Arc<Self>,
        preferred_ip: Option<String>,
    ) -> Result<MobilePortalStatusSnapshot, String> {
        let _life = self.lifecycle_lock.lock().await;

        {
            let state = self.state.read().await;
            if state.active {
                let interfaces = list_usable_lan_interfaces();
                let snap = state.to_snapshot(interfaces);
                drop(state);
                if let Some(pref) = preferred_ip {
                    if let Ok(updated) = self.set_selected_ip(pref).await {
                        return Ok(updated);
                    }
                }
                return Ok(snap);
            }
        }

        let primary_addr = SocketAddr::from(([0, 0, 0, 0], DEFAULT_MOBILE_PORT));
        let listener = match fs_ops::create_tuned_tcp_listener(primary_addr) {
            Ok(l) => l,
            Err(_) => {
                let fallback_addr = SocketAddr::from(([0, 0, 0, 0], 0));
                fs_ops::create_tuned_tcp_listener(fallback_addr)
                    .map_err(|e| format!("Gagal membuka port server Mobile Portal: {e}"))?
            }
        };

        let port = listener
            .local_addr()
            .map_err(|e| format!("Gagal membaca alamat port Mobile Portal: {e}"))?
            .port();

        let interfaces = list_usable_lan_interfaces();
        let selected_ip = choose_portal_ip(&interfaces, preferred_ip.as_deref());
        let qr_token = random_token_hex_bytes(16)?;
        let url = format!("http://{selected_ip}:{port}/#t={qr_token}");
        let qr_data_url = generate_qr_svg_data_url(&url)?;

        let (stop_tx, stop_rx) = watch::channel(false);

        let manager = Arc::clone(self);
        let accept_handle = tokio::spawn(async move {
            run_accept_loop(manager, listener, stop_rx).await;
        });

        let snapshot = {
            let mut state = self.state.write().await;
            state.active = true;
            state.port = port;
            state.selected_ip = selected_ip;
            state.qr_token = qr_token;
            state.url = url;
            state.qr_data_url = qr_data_url;
            state.interfaces = interfaces.clone();
            state.clients.clear();
            state.upload_batches.clear();
            state.auth_rate_limits.clear();
            state.next_text_seq = 0;
            state.stop_tx = Some(stop_tx);
            state.accept_handle = Some(accept_handle);
            state.to_snapshot(interfaces)
        };

        self.emit_snapshot(&snapshot);
        Ok(snapshot)
    }

    pub async fn stop(&self) -> MobilePortalStatusSnapshot {
        let _life = self.lifecycle_lock.lock().await;

        let (stop_tx, accept_handle) = {
            let mut state = self.state.write().await;
            if !state.active && state.stop_tx.is_none() && state.accept_handle.is_none() {
                let interfaces = list_usable_lan_interfaces();
                return state.to_snapshot(interfaces);
            }
            state.active = false;
            (state.stop_tx.take(), state.accept_handle.take())
        };

        if let Some(tx) = stop_tx {
            let _ = tx.send(true);
        }
        self.cancel_all_active_transfers();

        if self.active_tasks.load(Ordering::SeqCst) > 0 {
            let deadline = tokio::time::Instant::now() + Duration::from_millis(STOP_DRAIN_TIMEOUT_MS);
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

        if let Some(handle) = accept_handle {
            handle.abort();
            let _ = handle.await;
        }

        let orphaned_parts: Vec<PathBuf> = {
            let mut guard = self
                .active_part_paths
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.drain().map(|(_, p)| p).collect()
        };
        for part_path in orphaned_parts {
            fs_ops::remove_file_with_retry(&part_path).await;
        }
        {
            let mut guard = self
                .active_transfers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.clear();
        }

        let interfaces = list_usable_lan_interfaces();
        let snapshot = {
            let mut state = self.state.write().await;
            state.active = false;
            state.port = 0;
            state.selected_ip.clear();
            state.qr_token.clear();
            state.url.clear();
            state.qr_data_url.clear();
            state.interfaces = interfaces.clone();
            state.clients.clear();
            state.upload_batches.clear();
            state.auth_rate_limits.clear();
            state.next_text_seq = 0;
            state.to_snapshot(interfaces)
        };

        self.emit_snapshot(&snapshot);
        snapshot
    }

    pub async fn shutdown(&self) {
        let _ = self.stop().await;
    }

    pub async fn set_selected_ip(&self, ip: String) -> Result<MobilePortalStatusSnapshot, String> {
        let trimmed = ip.trim().to_string();
        let interfaces = list_usable_lan_interfaces();
        if !interfaces.iter().any(|iface| iface.ip == trimmed) {
            return Err(format!(
                "Alamat IP '{trimmed}' tidak ditemukan pada antarmuka LAN aktif"
            ));
        }

        let snapshot = {
            let mut state = self.state.write().await;
            state.interfaces = interfaces.clone();
            state.selected_ip = trimmed;
            if state.active && state.port > 0 && !state.qr_token.is_empty() {
                let url = format!("http://{}:{}/#t={}", state.selected_ip, state.port, state.qr_token);
                let qr_data_url = generate_qr_svg_data_url(&url)?;
                state.url = url;
                state.qr_data_url = qr_data_url;
            }
            state.to_snapshot(interfaces)
        };

        self.emit_snapshot(&snapshot);
        Ok(snapshot)
    }

    pub async fn set_shared_paths(
        &self,
        paths: Vec<String>,
    ) -> Result<MobilePortalStatusSnapshot, String> {
        let (files, total_bytes, skipped_count) = if paths.is_empty() {
            (Vec::new(), 0u64, 0usize)
        } else {
            let payload = tokio::task::spawn_blocking(move || fs_ops::collect_files_to_send(&paths))
                .await
                .map_err(|e| format!("Gagal memindai file untuk ponsel: {e}"))??;
            (payload.files, payload.total_bytes, payload.skipped_count)
        };

        if skipped_count > 0 {
            self.sink.on_warning(&format!(
                "{skipped_count} file/folder dilewati karena izin akses ditolak (PermissionDenied)."
            ));
        }

        let interfaces = list_usable_lan_interfaces();
        let snapshot = {
            let mut state = self.state.write().await;
            state.interfaces = interfaces.clone();
            state.shared_files = files;
            state.shared_total_bytes = total_bytes;
            state.to_snapshot(interfaces)
        };

        self.emit_snapshot(&snapshot);
        Ok(snapshot)
    }

    pub async fn set_auto_accept_uploads(&self, enabled: bool) -> MobilePortalStatusSnapshot {
        let interfaces = list_usable_lan_interfaces();
        let snapshot = {
            let mut state = self.state.write().await;
            state.interfaces = interfaces.clone();
            state.auto_accept_uploads = enabled;
            if enabled {
                for batch in &mut state.upload_batches {
                    if batch.request.status == MobileClientStatus::Pending {
                        batch.request.status = MobileClientStatus::Approved;
                    }
                }
            }
            state.to_snapshot(interfaces)
        };

        self.emit_snapshot(&snapshot);
        snapshot
    }

    pub async fn respond_client(
        &self,
        client_id: &str,
        approve: bool,
    ) -> Result<MobilePortalStatusSnapshot, String> {
        let interfaces = list_usable_lan_interfaces();
        let snapshot = {
            let mut state = self.state.write().await;
            state.interfaces = interfaces.clone();
            let Some(client) = state
                .clients
                .iter_mut()
                .find(|c| c.info.client_id == client_id)
            else {
                return Err(format!("Perangkat ponsel '{client_id}' tidak ditemukan"));
            };
            client.info.status = if approve {
                MobileClientStatus::Approved
            } else {
                MobileClientStatus::Rejected
            };
            if !approve {
                client.text_messages.clear();
                client.text_rate_limiter.clear();
                for batch in &mut state.upload_batches {
                    if batch.request.client_id == client_id
                        && batch.request.status == MobileClientStatus::Pending
                    {
                        batch.request.status = MobileClientStatus::Rejected;
                    }
                }
            }
            state.to_snapshot(interfaces)
        };

        if !approve {
            self.cancel_transfers_for_client(client_id);
        }

        self.emit_snapshot(&snapshot);
        Ok(snapshot)
    }

    pub async fn revoke_client(&self, client_id: &str) -> Result<MobilePortalStatusSnapshot, String> {
        let interfaces = list_usable_lan_interfaces();
        let snapshot = {
            let mut state = self.state.write().await;
            state.interfaces = interfaces.clone();
            let Some(client) = state
                .clients
                .iter_mut()
                .find(|c| c.info.client_id == client_id)
            else {
                return Err(format!("Perangkat ponsel '{client_id}' tidak ditemukan"));
            };
            client.info.status = MobileClientStatus::Rejected;
            client.text_messages.clear();
            client.text_rate_limiter.clear();
            for batch in &mut state.upload_batches {
                if batch.request.client_id == client_id
                    && batch.request.status == MobileClientStatus::Pending
                {
                    batch.request.status = MobileClientStatus::Rejected;
                }
            }
            state.to_snapshot(interfaces)
        };

        self.cancel_transfers_for_client(client_id);
        self.emit_snapshot(&snapshot);
        Ok(snapshot)
    }

    pub async fn respond_upload_batch(
        &self,
        batch_id: &str,
        approve: bool,
    ) -> Result<MobilePortalStatusSnapshot, String> {
        let interfaces = list_usable_lan_interfaces();
        let snapshot = {
            let mut state = self.state.write().await;
            state.interfaces = interfaces.clone();
            let Some(batch) = state
                .upload_batches
                .iter_mut()
                .find(|b| b.request.batch_id == batch_id)
            else {
                return Err(format!("Permintaan upload '{batch_id}' tidak ditemukan"));
            };
            batch.request.status = if approve {
                MobileClientStatus::Approved
            } else {
                MobileClientStatus::Rejected
            };
            state.to_snapshot(interfaces)
        };

        self.emit_snapshot(&snapshot);
        Ok(snapshot)
    }

    pub async fn cancel_transfer(&self, session_id: &str) -> Result<(), String> {
        let cancel_tx = {
            let guard = self
                .active_transfers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.get(session_id).map(|entry| entry.cancel_tx.clone())
        };
        match cancel_tx {
            Some(tx) => {
                let _ = tx.send(true);
                Ok(())
            }
            None => Err(format!("Sesi transfer ponsel '{session_id}' tidak aktif")),
        }
    }

    pub async fn status(&self) -> MobilePortalStatusSnapshot {
        let interfaces = list_usable_lan_interfaces();
        let state = self.state.read().await;
        state.to_snapshot(interfaces)
    }

    pub async fn has_active_transfers(&self) -> bool {
        let guard = self
            .active_transfers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        !guard.is_empty()
    }

    pub async fn send_text_to_client(
        &self,
        client_id: &str,
        message_id: String,
        text: String,
        sent_at_unix: u64,
    ) -> Result<(), String> {
        let cleaned = sanitize_text_message(&text)?;
        let trimmed_id = message_id.trim();
        let msg_id = if trimmed_id.is_empty() {
            Uuid::new_v4().to_string()
        } else if trimmed_id.len() > 128 {
            return Err("ID pesan terlalu panjang".to_string());
        } else {
            trimmed_id.to_string()
        };

        let mut state = self.state.write().await;
        if !state.active {
            return Err("Perangkat HP belum diizinkan atau sudah terputus".to_string());
        }
        let Some(client_idx) = state.clients.iter().position(|c| {
            c.info.client_id == client_id && c.info.status == MobileClientStatus::Approved
        }) else {
            return Err("Perangkat HP belum diizinkan atau sudah terputus".to_string());
        };

        state.next_text_seq = state.next_text_seq.saturating_add(1);
        let seq = state.next_text_seq;
        let msg = MobileTextMessage {
            seq,
            id: msg_id,
            direction: "from_pc".to_string(),
            text: cleaned,
            sent_at_unix,
        };
        state.clients[client_idx].push_text_message(msg);
        Ok(())
    }
}

fn choose_portal_ip(interfaces: &[LanInterfaceInfo], preferred_ip: Option<&str>) -> String {
    if let Some(pref) = preferred_ip {
        let trimmed = pref.trim();
        if interfaces.iter().any(|iface| iface.ip == trimmed) {
            return trimmed.to_string();
        }
    }
    if let Some(first) = interfaces.first() {
        return first.ip.clone();
    }
    if cfg!(debug_assertions) || cfg!(test) {
        return "127.0.0.1".to_string();
    }
    detect_local_ip()
}

async fn run_accept_loop(
    manager: Arc<MobilePortalManager>,
    listener: tokio::net::TcpListener,
    mut stop_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, peer_addr)) => {
                        let allow_loopback = cfg!(debug_assertions) || cfg!(test);
                        if !is_ip_on_local_lan(peer_addr.ip(), allow_loopback) {
                            drop(stream);
                            continue;
                        }
                        let Some(ip_permit) = manager.try_acquire_ip_conn(peer_addr.ip()) else {
                            drop(stream);
                            continue;
                        };
                        let Ok(global_permit) = Arc::clone(&manager.conn_semaphore).try_acquire_owned() else {
                            drop(ip_permit);
                            drop(stream);
                            continue;
                        };

                        fs_ops::tune_tcp_stream(&stream);
                        let mgr = Arc::clone(&manager);
                        let conn_stop = stop_rx.clone();
                        let task_guard = ActiveTaskGuard::new(
                            Arc::clone(&manager.active_tasks),
                            Arc::clone(&manager.idle_notify),
                        );

                        tokio::spawn(async move {
                            let _ip_permit = ip_permit;
                            let _global_permit = global_permit;
                            let _task_guard = task_guard;
                            serve_connection(mgr, stream, peer_addr, conn_stop).await;
                        });
                    }
                    Err(e) => {
                        eprintln!("[mobile-portal] Listener accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
            res = stop_rx.changed() => {
                if res.is_err() || *stop_rx.borrow() {
                    break;
                }
            }
        }
    }
}

async fn serve_connection(
    manager: Arc<MobilePortalManager>,
    stream: tokio::net::TcpStream,
    peer_addr: SocketAddr,
    mut stop_rx: watch::Receiver<bool>,
) {
    let io = TokioIo::new(stream);
    let peer_ip = peer_addr.ip();

    let stop_for_svc = stop_rx.clone();
    let svc = service_fn(move |req: Request<Incoming>| {
        let mgr = Arc::clone(&manager);
        let req_stop = stop_for_svc.clone();
        async move {
            let resp = mgr.handle_http_request(req, peer_ip, req_stop).await;
            Ok::<Response<RespBody>, Infallible>(resp)
        }
    });

    let conn = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(HEADER_READ_TIMEOUT_SECS))
        .keep_alive(true)
        .serve_connection(io, svc);
    tokio::pin!(conn);

    tokio::select! {
        _ = &mut conn => {}
        res = wait_stop_signal(&mut stop_rx) => {
            let _ = res;
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(Duration::from_millis(800), conn).await;
        }
    }
}

async fn wait_stop_signal(rx: &mut watch::Receiver<bool>) -> Result<(), watch::error::RecvError> {
    while !*rx.borrow() {
        rx.changed().await?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// HTTP Routing & Security Enforcement
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct AuthRequestJson {
    token: String,
}

#[derive(Serialize)]
struct AuthStatusJson<'a> {
    status: &'a str,
    pc_name: &'a str,
    auto_accept_uploads: bool,
    csrf_token: &'a str,
}

#[derive(Deserialize)]
struct UploadBatchPostJson {
    batch_id: String,
    files: Vec<MobileUploadFilePreview>,
}

#[derive(Serialize)]
struct UploadBatchStatusJson<'a> {
    batch_id: &'a str,
    status: MobileClientStatus,
}

#[derive(Serialize)]
struct ManifestResponseJson<'a> {
    files: Vec<MobileSharedItemView>,
    total_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pc_name: Option<&'a str>,
}

#[derive(Serialize)]
struct ErrorJson<'a> {
    error: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<&'a str>,
}

#[derive(Deserialize)]
struct MobileTextPostJson {
    #[serde(default)]
    message_id: String,
    text: String,
}

#[derive(Serialize)]
struct MobileTextListResponseJson {
    latest_seq: u64,
    messages: Vec<MobileTextMessage>,
}

#[derive(Serialize)]
struct MobileTextPostResponseJson {
    message: MobileTextMessage,
}

impl MobilePortalManager {
    async fn handle_http_request(
        self: &Arc<Self>,
        req: Request<Incoming>,
        peer_ip: IpAddr,
        stop_rx: watch::Receiver<bool>,
    ) -> Response<RespBody> {
        let method = req.method().clone();
        let path = req.uri().path().to_string();
        let query = req.uri().query().map(ToString::to_string);

        let host_header = match validate_host_header(&self.state, req.headers()).await {
            Ok(h) => h,
            Err(msg) => return json_error(StatusCode::FORBIDDEN, &msg, Some("unauthorized")),
        };

        if method == Method::POST && path != "/api/auth" {
            if let Err(msg) = validate_origin_header(req.headers(), &host_header) {
                return json_error(StatusCode::FORBIDDEN, &msg, Some("unauthorized"));
            }
        }

        match (method, path.as_str()) {
            (Method::GET, "/") => html_response(MOBILE_PORTAL_HTML),
            (Method::POST, "/api/auth") => self.handle_auth(req, peer_ip).await,
            (Method::GET, "/api/status") => self.handle_status(req.headers(), peer_ip).await,
            (Method::GET, "/api/manifest") => self.handle_manifest(req.headers(), peer_ip).await,
            (Method::POST, "/api/upload-batch") => {
                self.handle_upload_batch_post(req, peer_ip).await
            }
            (Method::GET, "/api/upload-batch") => {
                self.handle_upload_batch_get(req.headers(), peer_ip, query.as_deref())
                    .await
            }
            (Method::POST, "/api/upload") => {
                self.handle_upload(req, peer_ip, stop_rx).await
            }
            (Method::GET, "/api/text") => {
                self.handle_text_get(req.headers(), peer_ip, query.as_deref())
                    .await
            }
            (Method::POST, "/api/text") => self.handle_text_post(req, peer_ip).await,
            (Method::GET | Method::HEAD, p) if p.starts_with("/api/files/") => {
                let is_head = *req.method() == Method::HEAD;
                let idx_str = &p["/api/files/".len()..];
                self.handle_file_download(req.headers(), peer_ip, idx_str, is_head, stop_rx)
                    .await
            }
            _ => json_error(StatusCode::NOT_FOUND, "Not found", None),
        }
    }

    async fn handle_auth(
        &self,
        req: Request<Incoming>,
        peer_ip: IpAddr,
    ) -> Response<RespBody> {
        {
            let mut state = self.state.write().await;
            if !state.active || state.qr_token.is_empty() {
                return json_error(StatusCode::FORBIDDEN, "Portal inactive", Some("unauthorized"));
            }
            if let Some(retry_after) = check_auth_lockout(&mut state.auth_rate_limits, peer_ip) {
                let mut resp = json_error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "Too many failed authentication attempts",
                    Some("unauthorized"),
                );
                if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
                    resp.headers_mut().insert(header::RETRY_AFTER, val);
                }
                return resp;
            }
        }

        let user_agent = req
            .headers()
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let existing_cookie = extract_session_cookie(req.headers());

        let body_bytes = match read_bounded_body(req.into_body(), MAX_AUTH_BODY_BYTES).await {
            Ok(b) => b,
            Err(status) => {
                return json_error(status, "Invalid request body", Some("unauthorized"));
            }
        };

        let parsed: AuthRequestJson = match serde_json::from_slice(&body_bytes) {
            Ok(p) => p,
            Err(_) => {
                let locked = self.record_auth_failure(peer_ip).await;
                if locked {
                    return rate_limited_response();
                }
                return json_error(StatusCode::UNAUTHORIZED, "Invalid token payload", Some("unauthorized"));
            }
        };

        let submitted_token = parsed.token.trim();

        enum AuthOutcome {
            Success {
                status_str: &'static str,
                auto_accept: bool,
                csrf_token: String,
                set_cookie: Option<String>,
            },
            BadToken,
            Inactive,
        }

        let mut emit_snap: Option<MobilePortalStatusSnapshot> = None;
        let outcome = {
            let mut state = self.state.write().await;
            if !state.active || state.qr_token.is_empty() {
                AuthOutcome::Inactive
            } else if !constant_time_eq_bytes(submitted_token.as_bytes(), state.qr_token.as_bytes()) {
                AuthOutcome::BadToken
            } else {
                state.auth_rate_limits.remove(&peer_ip);

                let reused_idx = existing_cookie.as_deref().and_then(|cookie_tok| {
                    state.clients.iter().position(|c| {
                        c.peer_ip_addr == peer_ip
                            && c.info.status != MobileClientStatus::Rejected
                            && constant_time_eq_bytes(
                                cookie_tok.as_bytes(),
                                c.session_token.as_bytes(),
                            )
                    })
                });

                if let Some(idx) = reused_idx {
                    let client = &state.clients[idx];
                    AuthOutcome::Success {
                        status_str: client_status_str(client.info.status),
                        auto_accept: state.auto_accept_uploads,
                        csrf_token: client.csrf_token.clone(),
                        set_cookie: None,
                    }
                } else {
                    let session_token = match random_token_hex_bytes(32) {
                        Ok(t) => t,
                        Err(_) => {
                            return json_error(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "Token generation failed",
                                None,
                            );
                        }
                    };
                    let csrf_token = match random_token_hex_bytes(16) {
                        Ok(t) => t,
                        Err(_) => {
                            return json_error(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "CSRF generation failed",
                                None,
                            );
                        }
                    };
                    let client_id = Uuid::new_v4().to_string();
                    let device_label = parse_device_label(user_agent.as_deref());
                    let info = MobileClientInfo {
                        client_id,
                        peer_ip: peer_ip.to_string(),
                        device_label,
                        status: MobileClientStatus::Pending,
                        requested_at_unix: now_unix_secs(),
                    };

                    if state.clients.len() >= MAX_MOBILE_CLIENTS {
                        if let Some(evict_idx) = state
                            .clients
                            .iter()
                            .position(|c| c.info.status == MobileClientStatus::Rejected)
                        {
                            state.clients.remove(evict_idx);
                        } else {
                            state.clients.remove(0);
                        }
                    }

                    state.clients.push(ClientSession {
                        info,
                        peer_ip_addr: peer_ip,
                        session_token: session_token.clone(),
                        csrf_token: csrf_token.clone(),
                        text_messages: VecDeque::new(),
                        text_rate_limiter: TextRateLimiter::default(),
                    });

                    let interfaces = list_usable_lan_interfaces();
                    state.interfaces = interfaces.clone();
                    emit_snap = Some(state.to_snapshot(interfaces));

                    AuthOutcome::Success {
                        status_str: "pending",
                        auto_accept: state.auto_accept_uploads,
                        csrf_token,
                        set_cookie: Some(format!(
                            "{SESSION_COOKIE_NAME}={session_token}; HttpOnly; SameSite=Strict; Path=/"
                        )),
                    }
                }
            }
        };

        if let Some(snap) = emit_snap {
            self.emit_snapshot(&snap);
        }

        match outcome {
            AuthOutcome::Inactive => {
                json_error(StatusCode::FORBIDDEN, "Portal inactive", Some("unauthorized"))
            }
            AuthOutcome::BadToken => {
                let locked = self.record_auth_failure(peer_ip).await;
                if locked {
                    rate_limited_response()
                } else {
                    json_error(StatusCode::UNAUTHORIZED, "Invalid QR token", Some("unauthorized"))
                }
            }
            AuthOutcome::Success {
                status_str,
                auto_accept,
                csrf_token,
                set_cookie,
            } => {
                let mut resp = json_response(
                    StatusCode::OK,
                    &AuthStatusJson {
                        status: status_str,
                        pc_name: &self.pc_name,
                        auto_accept_uploads: auto_accept,
                        csrf_token: &csrf_token,
                    },
                );
                if let Some(cookie_val) = set_cookie {
                    if let Ok(hv) = HeaderValue::from_str(&cookie_val) {
                        resp.headers_mut().insert(header::SET_COOKIE, hv);
                    }
                }
                resp
            }
        }
    }

    async fn record_auth_failure(&self, peer_ip: IpAddr) -> bool {
        let mut state = self.state.write().await;
        let now = Instant::now();
        if state.auth_rate_limits.len() >= MAX_AUTH_RATE_LIMIT_IPS
            && !state.auth_rate_limits.contains_key(&peer_ip)
        {
            state.auth_rate_limits.retain(|_, v| {
                v.locked_until.is_some_and(|u| u > now)
                    || now.duration_since(v.window_started).as_secs() < AUTH_LOCKOUT_SECS
            });
            if state.auth_rate_limits.len() >= MAX_AUTH_RATE_LIMIT_IPS {
                if let Some(oldest) = state
                    .auth_rate_limits
                    .iter()
                    .min_by_key(|(_, v)| v.window_started)
                    .map(|(ip, _)| *ip)
                {
                    state.auth_rate_limits.remove(&oldest);
                }
            }
        }

        let entry = state
            .auth_rate_limits
            .entry(peer_ip)
            .or_insert_with(|| AuthRateLimitEntry {
                failures: 0,
                window_started: now,
                locked_until: None,
            });
        if now.duration_since(entry.window_started).as_secs() >= AUTH_LOCKOUT_SECS {
            entry.failures = 0;
            entry.window_started = now;
            entry.locked_until = None;
        }
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= AUTH_MAX_FAILED_ATTEMPTS {
            entry.locked_until = Some(now + Duration::from_secs(AUTH_LOCKOUT_SECS));
            true
        } else {
            false
        }
    }

    async fn authenticate_session(
        &self,
        headers: &HeaderMap,
        peer_ip: IpAddr,
        require_approved: bool,
        require_csrf: bool,
    ) -> Result<(ClientSession, bool), Response<RespBody>> {
        let Some(cookie_tok) = extract_session_cookie(headers) else {
            return Err(json_error(
                StatusCode::UNAUTHORIZED,
                "Missing session cookie",
                Some("unauthorized"),
            ));
        };

        let state = self.state.read().await;
        if !state.active {
            return Err(json_error(
                StatusCode::FORBIDDEN,
                "Portal inactive",
                Some("unauthorized"),
            ));
        }

        let Some(client) = state.clients.iter().find(|c| {
            c.peer_ip_addr == peer_ip
                && constant_time_eq_bytes(cookie_tok.as_bytes(), c.session_token.as_bytes())
        }) else {
            return Err(json_error(
                StatusCode::UNAUTHORIZED,
                "Invalid session",
                Some("unauthorized"),
            ));
        };

        if require_approved && client.info.status != MobileClientStatus::Approved {
            let status_name = client_status_str(client.info.status);
            return Err(json_error(
                StatusCode::FORBIDDEN,
                "Client is not approved",
                Some(status_name),
            ));
        }

        if require_csrf {
            let csrf_hdr = headers
                .get("x-ft-csrf")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if csrf_hdr.is_empty()
                || !constant_time_eq_bytes(csrf_hdr.as_bytes(), client.csrf_token.as_bytes())
            {
                return Err(json_error(
                    StatusCode::FORBIDDEN,
                    "Invalid CSRF token",
                    Some("unauthorized"),
                ));
            }
        }

        Ok((client.clone(), state.auto_accept_uploads))
    }

    async fn handle_status(&self, headers: &HeaderMap, peer_ip: IpAddr) -> Response<RespBody> {
        let (client, auto_accept) = match self
            .authenticate_session(headers, peer_ip, false, false)
            .await
        {
            Ok(v) => v,
            Err(resp) => return resp,
        };

        let status_str = client_status_str(client.info.status);
        let csrf = if client.info.status == MobileClientStatus::Rejected {
            ""
        } else {
            client.csrf_token.as_str()
        };

        json_response(
            StatusCode::OK,
            &AuthStatusJson {
                status: status_str,
                pc_name: &self.pc_name,
                auto_accept_uploads: auto_accept,
                csrf_token: csrf,
            },
        )
    }

    async fn handle_manifest(&self, headers: &HeaderMap, peer_ip: IpAddr) -> Response<RespBody> {
        if let Err(resp) = self
            .authenticate_session(headers, peer_ip, true, false)
            .await
        {
            return resp;
        }

        let (files, total_bytes) = {
            let state = self.state.read().await;
            let list: Vec<MobileSharedItemView> = state
                .shared_files
                .iter()
                .map(|(_, entry)| MobileSharedItemView {
                    index: entry.index,
                    name: entry.relative_path.clone(),
                    size: entry.size,
                })
                .collect();
            (list, state.shared_total_bytes)
        };

        json_response(
            StatusCode::OK,
            &ManifestResponseJson {
                files,
                total_bytes,
                pc_name: Some(&self.pc_name),
            },
        )
    }

    async fn handle_text_get(
        &self,
        headers: &HeaderMap,
        peer_ip: IpAddr,
        query: Option<&str>,
    ) -> Response<RespBody> {
        let (client, _) = match self
            .authenticate_session(headers, peer_ip, true, false)
            .await
        {
            Ok(v) => v,
            Err(resp) => return resp,
        };

        let since_seq = match extract_query_param(query, "since_seq") {
            Some(raw) => match raw.parse::<u64>() {
                Ok(v) => v,
                Err(_) => return json_error(StatusCode::BAD_REQUEST, "Invalid since_seq", None),
            },
            None => 0,
        };

        let (latest_seq, messages) = {
            let state = self.state.read().await;
            let Some(session) = state
                .clients
                .iter()
                .find(|c| c.info.client_id == client.info.client_id)
            else {
                return json_error(StatusCode::UNAUTHORIZED, "Invalid session", Some("unauthorized"));
            };
            let latest_seq = session.text_messages.back().map(|m| m.seq).unwrap_or(0);
            let messages = session
                .text_messages
                .iter()
                .filter(|m| m.seq > since_seq)
                .cloned()
                .collect();
            (latest_seq, messages)
        };

        json_response(
            StatusCode::OK,
            &MobileTextListResponseJson {
                latest_seq,
                messages,
            },
        )
    }

    async fn handle_text_post(
        &self,
        req: Request<Incoming>,
        peer_ip: IpAddr,
    ) -> Response<RespBody> {
        let (client, _) = match self
            .authenticate_session(req.headers(), peer_ip, true, true)
            .await
        {
            Ok(v) => v,
            Err(resp) => return resp,
        };

        let body_bytes = match read_bounded_body(req.into_body(), MAX_TEXT_FRAME_PAYLOAD).await {
            Ok(b) => b,
            Err(status) => return json_error(status, "Invalid text request body", None),
        };

        let parsed: MobileTextPostJson = match serde_json::from_slice(&body_bytes) {
            Ok(p) => p,
            Err(_) => return json_error(StatusCode::BAD_REQUEST, "Malformed text JSON", None),
        };

        let trimmed_id = parsed.message_id.trim();
        let message_id = if trimmed_id.is_empty() {
            Uuid::new_v4().to_string()
        } else if trimmed_id.len() > 128 {
            return json_error(StatusCode::BAD_REQUEST, "Invalid message_id", None);
        } else {
            trimmed_id.to_string()
        };

        enum TextPostOutcome {
            Stored(MobileTextMessage, MobileIncomingText),
            NotApproved(MobileClientStatus),
            Unauthorized,
            RateLimited,
            InvalidText(String),
        }

        let outcome = {
            let mut state = self.state.write().await;
            if !state.active {
                TextPostOutcome::Unauthorized
            } else if let Some(client_idx) = state
                .clients
                .iter()
                .position(|c| c.info.client_id == client.info.client_id)
            {
                let status = state.clients[client_idx].info.status;
                if status != MobileClientStatus::Approved {
                    TextPostOutcome::NotApproved(status)
                } else if state.clients[client_idx]
                    .text_rate_limiter
                    .check_and_record(Instant::now())
                    .is_err()
                {
                    TextPostOutcome::RateLimited
                } else {
                    match sanitize_text_message(&parsed.text) {
                        Err(err) => TextPostOutcome::InvalidText(err),
                        Ok(cleaned) => {
                            state.next_text_seq = state.next_text_seq.saturating_add(1);
                            let seq = state.next_text_seq;
                            let sent_at_unix = now_unix_secs();
                            let msg = MobileTextMessage {
                                seq,
                                id: message_id.clone(),
                                direction: "from_phone".to_string(),
                                text: cleaned.clone(),
                                sent_at_unix,
                            };
                            let peer_ip_str = state.clients[client_idx].info.peer_ip.clone();
                            let device_label = state.clients[client_idx].info.device_label.clone();
                            state.clients[client_idx].push_text_message(msg.clone());
                            let incoming = MobileIncomingText {
                                client_id: client.info.client_id.clone(),
                                peer_ip: peer_ip_str,
                                device_label,
                                message_id,
                                text: cleaned,
                                sent_at_unix,
                            };
                            TextPostOutcome::Stored(msg, incoming)
                        }
                    }
                }
            } else {
                TextPostOutcome::Unauthorized
            }
        };

        match outcome {
            TextPostOutcome::Unauthorized => json_error(
                StatusCode::UNAUTHORIZED,
                "Invalid session",
                Some("unauthorized"),
            ),
            TextPostOutcome::NotApproved(status) => json_error(
                StatusCode::FORBIDDEN,
                "Client is not approved",
                Some(client_status_str(status)),
            ),
            TextPostOutcome::RateLimited => json_error(
                StatusCode::TOO_MANY_REQUESTS,
                "Terlalu banyak pesan, tunggu sebentar",
                None,
            ),
            TextPostOutcome::InvalidText(err) => json_error(StatusCode::BAD_REQUEST, &err, None),
            TextPostOutcome::Stored(msg, incoming) => {
                let cb = {
                    let guard = self.text_cb.lock().unwrap_or_else(|e| e.into_inner());
                    guard.clone()
                };
                if let Some(handler) = cb {
                    handler(incoming);
                }
                json_response(StatusCode::OK, &MobileTextPostResponseJson { message: msg })
            }
        }
    }

    async fn handle_upload_batch_post(
        &self,
        req: Request<Incoming>,
        peer_ip: IpAddr,
    ) -> Response<RespBody> {
        let (client, auto_accept) = match self
            .authenticate_session(req.headers(), peer_ip, true, true)
            .await
        {
            Ok(v) => v,
            Err(resp) => return resp,
        };

        let body_bytes = match read_bounded_body(req.into_body(), MAX_BATCH_BODY_BYTES).await {
            Ok(b) => b,
            Err(status) => return json_error(status, "Invalid batch request body", None),
        };

        let parsed: UploadBatchPostJson = match serde_json::from_slice(&body_bytes) {
            Ok(p) => p,
            Err(_) => return json_error(StatusCode::BAD_REQUEST, "Malformed batch JSON", None),
        };

        let batch_id = parsed.batch_id.trim().to_string();
        if batch_id.is_empty()
            || batch_id.len() > 128
            || !batch_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return json_error(StatusCode::BAD_REQUEST, "Invalid batch_id", None);
        }
        if parsed.files.is_empty() || parsed.files.len() > MAX_BATCH_FILES {
            return json_error(StatusCode::BAD_REQUEST, "Invalid batch file count", None);
        }

        let mut total_bytes = 0u64;
        let mut sanitized_files = Vec::with_capacity(parsed.files.len());
        for f in parsed.files {
            if sanitize_relative_path(&f.name).is_err() {
                return json_error(StatusCode::BAD_REQUEST, "Unsafe file path in batch", None);
            }
            total_bytes = match total_bytes.checked_add(f.size) {
                Some(v) => v,
                None => return json_error(StatusCode::BAD_REQUEST, "Total size overflow", None),
            };
            sanitized_files.push(MobileUploadFilePreview {
                name: f.name,
                size: f.size,
            });
        }

        let mut emit_snap: Option<MobilePortalStatusSnapshot> = None;
        let resp_status = {
            let mut state = self.state.write().await;
            if let Some(existing) = state
                .upload_batches
                .iter()
                .find(|b| b.request.batch_id == batch_id)
            {
                if existing.request.client_id != client.info.client_id {
                    return json_error(StatusCode::FORBIDDEN, "Batch belongs to another client", None);
                }
                existing.request.status
            } else {
                let status = if state.auto_accept_uploads || auto_accept {
                    MobileClientStatus::Approved
                } else {
                    MobileClientStatus::Pending
                };

                if state.upload_batches.len() >= MAX_UPLOAD_BATCHES {
                    if let Some(evict_idx) = state
                        .upload_batches
                        .iter()
                        .position(|b| b.request.status != MobileClientStatus::Pending)
                    {
                        state.upload_batches.remove(evict_idx);
                    } else {
                        state.upload_batches.remove(0);
                    }
                }

                let req_rec = MobileUploadBatchRequest {
                    batch_id: batch_id.clone(),
                    client_id: client.info.client_id.clone(),
                    peer_ip: client.info.peer_ip.clone(),
                    device_label: client.info.device_label.clone(),
                    file_count: sanitized_files.len(),
                    total_bytes,
                    files: sanitized_files,
                    status,
                };
                state.upload_batches.push(UploadBatchRecord { request: req_rec });

                if status == MobileClientStatus::Pending {
                    let interfaces = list_usable_lan_interfaces();
                    state.interfaces = interfaces.clone();
                    emit_snap = Some(state.to_snapshot(interfaces));
                }
                status
            }
        };

        if let Some(snap) = emit_snap {
            self.emit_snapshot(&snap);
        }

        json_response(
            StatusCode::OK,
            &UploadBatchStatusJson {
                batch_id: &batch_id,
                status: resp_status,
            },
        )
    }

    async fn handle_upload_batch_get(
        &self,
        headers: &HeaderMap,
        peer_ip: IpAddr,
        query: Option<&str>,
    ) -> Response<RespBody> {
        let (client, _) = match self
            .authenticate_session(headers, peer_ip, true, false)
            .await
        {
            Ok(v) => v,
            Err(resp) => return resp,
        };

        let Some(batch_id) = extract_query_param(query, "batch_id") else {
            return json_error(StatusCode::BAD_REQUEST, "Missing batch_id", None);
        };

        let state = self.state.read().await;
        let Some(batch) = state
            .upload_batches
            .iter()
            .find(|b| b.request.batch_id == batch_id && b.request.client_id == client.info.client_id)
        else {
            return json_error(StatusCode::NOT_FOUND, "Upload batch not found", None);
        };

        json_response(
            StatusCode::OK,
            &UploadBatchStatusJson {
                batch_id: &batch_id,
                status: batch.request.status,
            },
        )
    }

    async fn handle_file_download(
        self: &Arc<Self>,
        headers: &HeaderMap,
        peer_ip: IpAddr,
        idx_str: &str,
        is_head: bool,
        stop_rx: watch::Receiver<bool>,
    ) -> Response<RespBody> {
        let (client, _) = match self
            .authenticate_session(headers, peer_ip, true, false)
            .await
        {
            Ok(v) => v,
            Err(resp) => return resp,
        };

        let Ok(file_idx) = idx_str.parse::<u32>() else {
            return json_error(StatusCode::NOT_FOUND, "Invalid file index", None);
        };

        let found = {
            let state = self.state.read().await;
            state
                .shared_files
                .iter()
                .find(|(_, entry)| entry.index == file_idx)
                .cloned()
        };

        let Some((disk_path, entry)) = found else {
            return json_error(StatusCode::NOT_FOUND, "Shared file not found", None);
        };

        let path_check = disk_path.clone();
        let is_safe = tokio::task::spawn_blocking(move || {
            !fs_ops::is_windows_reparse_or_symlink_path(&path_check)
        })
        .await
        .unwrap_or(false);
        if !is_safe {
            return json_error(StatusCode::FORBIDDEN, "Refusing symlink or inaccessible file", None);
        }

        let long_path = fs_ops::to_long_path(&disk_path);
        let mut file = match File::open(&long_path).await {
            Ok(f) => f,
            Err(_) => return json_error(StatusCode::NOT_FOUND, "File unreadable", None),
        };
        let meta = match file.metadata().await {
            Ok(m) if m.is_file() => m,
            _ => return json_error(StatusCode::NOT_FOUND, "Not a regular file", None),
        };
        let file_size = meta.len();

        let range_hdr = headers.get(header::RANGE).and_then(|v| v.to_str().ok());
        let (status, start, len, content_range_hdr) = match parse_single_byte_range(range_hdr, file_size) {
            RangeParseResult::None => (StatusCode::OK, 0, file_size, None),
            RangeParseResult::Satisfiable { start, end } => {
                let len = end - start + 1;
                (
                    StatusCode::PARTIAL_CONTENT,
                    start,
                    len,
                    Some(format!("bytes {start}-{end}/{file_size}")),
                )
            }
            RangeParseResult::Unsatisfiable => {
                let mut resp = Response::builder()
                    .status(StatusCode::RANGE_NOT_SATISFIABLE)
                    .body(empty_body())
                    .unwrap();
                apply_common_security_headers(resp.headers_mut());
                if let Ok(hv) = HeaderValue::from_str(&format!("bytes */{file_size}")) {
                    resp.headers_mut().insert(header::CONTENT_RANGE, hv);
                }
                return resp;
            }
        };

        let basename = Path::new(&entry.relative_path)
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("download.bin");
        let content_disp = format_content_disposition(basename);

        if is_head {
            let mut resp = Response::builder()
                .status(status)
                .body(empty_body())
                .unwrap();
            apply_download_headers(
                resp.headers_mut(),
                &content_disp,
                len,
                content_range_hdr.as_deref(),
            );
            return resp;
        }

        if start > 0 && file.seek(SeekFrom::Start(start)).await.is_err() {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Failed to seek file", None);
        }

        let limited = file.take(len);
        let is_range = content_range_hdr.is_some();
        let is_probe = is_range && len <= TINY_RANGE_PROBE_LIMIT && (start + len < file_size || start > 0 && len <= 2);
        let should_emit_completed = (start + len == file_size) && (!is_range || len > TINY_RANGE_PROBE_LIMIT);

        let session_id = format!("mob-dl-{}", Uuid::new_v4().simple());
        let (cancel_tx, cancel_rx) = watch::channel(false);

        {
            let mut active = self
                .active_transfers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            active.insert(
                session_id.clone(),
                ActiveTransferEntry {
                    client_id: client.info.client_id.clone(),
                    cancel_tx,
                },
            );
        }

        let mut tracker = ProgressTracker::new(
            &session_id,
            "send",
            &client.info.device_label,
            1,
            len,
        );
        if !is_probe && len > 0 {
            tracker.emit_forced(
                &self.sink,
                &entry.relative_path,
                0,
                0,
                TransferStatus::Transferring,
            );
        }

        let active_guard = ActiveTaskGuard::new(
            Arc::clone(&self.active_tasks),
            Arc::clone(&self.idle_notify),
        );

        let stream_body = DownloadStreamBody {
            file: limited,
            buf: BytesMut::with_capacity(CHUNK_SIZE),
            remaining: len,
            total_len: len,
            bytes_sent: 0,
            session_id,
            peer_name: client.info.device_label,
            file_name: entry.relative_path,
            is_probe,
            should_emit_completed,
            finished: false,
            terminal_emitted: false,
            tracker,
            sink: Arc::clone(&self.sink),
            active_transfers: Arc::clone(&self.active_transfers),
            stop_rx,
            cancel_rx,
            _active_guard: active_guard,
        };

        let mut resp = Response::builder()
            .status(status)
            .body(stream_body.boxed())
            .unwrap();
        apply_download_headers(
            resp.headers_mut(),
            &content_disp,
            len,
            content_range_hdr.as_deref(),
        );
        resp
    }

    async fn handle_upload(
        self: &Arc<Self>,
        req: Request<Incoming>,
        peer_ip: IpAddr,
        mut stop_rx: watch::Receiver<bool>,
    ) -> Response<RespBody> {
        let (client, auto_accept) = match self
            .authenticate_session(req.headers(), peer_ip, true, true)
            .await
        {
            Ok(v) => v,
            Err(resp) => return resp,
        };

        if !auto_accept {
            let batch_id = req
                .headers()
                .get("x-upload-batch")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .trim()
                .to_string();
            if batch_id.is_empty() {
                return json_error(
                    StatusCode::FORBIDDEN,
                    "Missing approved upload batch",
                    None,
                );
            }
            let batch_approved = {
                let state = self.state.read().await;
                state.upload_batches.iter().any(|b| {
                    b.request.batch_id == batch_id
                        && b.request.client_id == client.info.client_id
                        && b.request.status == MobileClientStatus::Approved
                })
            };
            if !batch_approved {
                return json_error(
                    StatusCode::FORBIDDEN,
                    "Upload batch not approved",
                    None,
                );
            }
        }

        let Some(raw_name_hdr) = req
            .headers()
            .get("x-file-name")
            .and_then(|v| v.to_str().ok())
        else {
            return json_error(StatusCode::BAD_REQUEST, "Missing X-File-Name header", None);
        };
        let Ok(decoded_name) = percent_decode_str(raw_name_hdr).decode_utf8() else {
            return json_error(StatusCode::BAD_REQUEST, "Invalid X-File-Name encoding", None);
        };
        let rel_display = decoded_name.into_owned();
        let Ok(rel_path) = sanitize_relative_path(&rel_display) else {
            return json_error(StatusCode::BAD_REQUEST, "Unsafe file path", None);
        };

        let Some(file_size) = req
            .headers()
            .get("x-file-size")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
        else {
            return json_error(StatusCode::BAD_REQUEST, "Missing or invalid X-File-Size", None);
        };

        if let Some(cl_hdr) = req.headers().get(header::CONTENT_LENGTH) {
            let Ok(cl_str) = cl_hdr.to_str() else {
                return json_error(StatusCode::BAD_REQUEST, "Invalid Content-Length", None);
            };
            let Ok(cl) = cl_str.trim().parse::<u64>() else {
                return json_error(StatusCode::BAD_REQUEST, "Invalid Content-Length", None);
            };
            if cl != file_size {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "Content-Length does not match X-File-Size",
                    None,
                );
            }
        }

        let receive_dir = self.transfer_manager.get_receive_dir().await;
        if let Err(e) = fs_ops::ensure_staging_dir(&receive_dir).await {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, &e, None);
        }

        let final_path = receive_dir.join(&rel_path);
        let recv_check = receive_dir.clone();
        let final_check = final_path.clone();
        let symlink_ok = tokio::task::spawn_blocking(move || {
            fs_ops::verify_no_symlink_under(&recv_check, &final_check)
        })
        .await
        .map_err(|e| format!("Symlink check panicked: {e}"))
        .and_then(|r| r);
        if let Err(e) = symlink_ok {
            return json_error(StatusCode::FORBIDDEN, &e, None);
        }

        let uuid_simple = Uuid::new_v4().simple().to_string();
        let session_id = format!("mob-ul-{uuid_simple}");
        let staging_sid = format!("mobul{}", &uuid_simple[..24]);
        let part_path = fs_ops::staging_part_path(&receive_dir, &staging_sid, 0);

        let part_file = match fs_ops::open_part_file_new(&part_path).await {
            Ok(f) => f,
            Err(e) => {
                let status = if is_disk_full_io(&e) {
                    StatusCode::INSUFFICIENT_STORAGE
                } else {
                    StatusCode::INTERNAL_SERVER_ERROR
                };
                return json_error(status, &format!("Failed to open staging file: {e}"), None);
            }
        };

        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        {
            let mut active = self
                .active_transfers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            active.insert(
                session_id.clone(),
                ActiveTransferEntry {
                    client_id: client.info.client_id.clone(),
                    cancel_tx,
                },
            );
        }
        {
            let mut parts = self
                .active_part_paths
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            parts.insert(session_id.clone(), part_path.clone());
        }

        let _active_guard = ActiveTaskGuard::new(
            Arc::clone(&self.active_tasks),
            Arc::clone(&self.idle_notify),
        );

        let mut tracker = ProgressTracker::new(
            &session_id,
            "receive",
            &client.info.device_label,
            1,
            file_size,
        );
        tracker.emit_forced(
            &self.sink,
            &rel_display,
            0,
            0,
            TransferStatus::Transferring,
        );

        let mut writer = BufWriter::with_capacity(CHUNK_SIZE, part_file);
        let mut body = req.into_body();
        let mut bytes_received = 0u64;
        let mut failure: Option<(StatusCode, String, bool)> = None;

        loop {
            if *stop_rx.borrow() || *cancel_rx.borrow() {
                failure = Some((
                    StatusCode::REQUEST_TIMEOUT,
                    "Upload cancelled".to_string(),
                    true,
                ));
                break;
            }

            tokio::select! {
                frame_res = tokio::time::timeout(IDLE_READ_TIMEOUT, body.frame()) => {
                    match frame_res {
                        Ok(None) => break,
                        Ok(Some(Ok(frame))) => {
                            if let Ok(data) = frame.into_data() {
                                let Some(next_total) = bytes_received.checked_add(data.len() as u64) else {
                                    failure = Some((
                                        StatusCode::PAYLOAD_TOO_LARGE,
                                        "Upload byte count overflow".to_string(),
                                        false,
                                    ));
                                    break;
                                };
                                if next_total > file_size {
                                    failure = Some((
                                        StatusCode::PAYLOAD_TOO_LARGE,
                                        "Upload exceeded declared X-File-Size".to_string(),
                                        false,
                                    ));
                                    break;
                                }
                                if let Err(e) = writer.write_all(&data).await {
                                    let status = if is_disk_full_io(&e) {
                                        StatusCode::INSUFFICIENT_STORAGE
                                    } else {
                                        StatusCode::INTERNAL_SERVER_ERROR
                                    };
                                    failure = Some((status, format!("Disk write error: {e}"), false));
                                    break;
                                }
                                bytes_received = next_total;
                                tracker.record_bytes(data.len() as u64);
                                tracker.maybe_emit(
                                    &self.sink,
                                    &rel_display,
                                    0,
                                    bytes_received,
                                    TransferStatus::Transferring,
                                );
                            }
                        }
                        Ok(Some(Err(e))) => {
                            failure = Some((
                                StatusCode::BAD_REQUEST,
                                format!("Upload stream interrupted: {e}"),
                                true,
                            ));
                            break;
                        }
                        Err(_) => {
                            failure = Some((
                                StatusCode::REQUEST_TIMEOUT,
                                "Upload timed out waiting for data".to_string(),
                                false,
                            ));
                            break;
                        }
                    }
                }
                _ = wait_stop_signal(&mut stop_rx) => {
                    failure = Some((
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Portal stopped during upload".to_string(),
                        true,
                    ));
                    break;
                }
                _ = wait_stop_signal(&mut cancel_rx) => {
                    failure = Some((
                        StatusCode::CONFLICT,
                        "Upload cancelled by PC".to_string(),
                        true,
                    ));
                    break;
                }
            }
        }

        if failure.is_none() && bytes_received != file_size {
            failure = Some((
                StatusCode::BAD_REQUEST,
                format!("Incomplete upload: got {bytes_received} of {file_size} bytes"),
                true,
            ));
        }

        if let Some((status, msg, is_cancel)) = failure {
            drop(writer);
            fs_ops::remove_file_with_retry(&part_path).await;
            self.cleanup_upload_tracking(&session_id);
            if is_cancel {
                tracker.emit_forced(
                    &self.sink,
                    &rel_display,
                    0,
                    bytes_received,
                    TransferStatus::Cancelled,
                );
            } else {
                self.sink.on_error(TransferErrorEvent {
                    session_id,
                    direction: "receive".to_string(),
                    message: msg.clone(),
                    is_rejection: false,
                });
            }
            return json_error(status, &msg, None);
        }

        if let Err(e) = writer.flush().await {
            let status = if is_disk_full_io(&e) {
                StatusCode::INSUFFICIENT_STORAGE
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            drop(writer);
            fs_ops::remove_file_with_retry(&part_path).await;
            self.cleanup_upload_tracking(&session_id);
            let msg = format!("Failed to flush upload file: {e}");
            self.sink.on_error(TransferErrorEvent {
                session_id,
                direction: "receive".to_string(),
                message: msg.clone(),
                is_rejection: false,
            });
            return json_error(status, &msg, None);
        }
        drop(writer);

        let recv_check = receive_dir.clone();
        let final_check = final_path.clone();
        let recheck = tokio::task::spawn_blocking(move || {
            fs_ops::verify_no_symlink_under(&recv_check, &final_check)
        })
        .await
        .map_err(|e| format!("Symlink check panicked: {e}"))
        .and_then(|r| r);
        if let Err(e) = recheck {
            fs_ops::remove_file_with_retry(&part_path).await;
            self.cleanup_upload_tracking(&session_id);
            self.sink.on_error(TransferErrorEvent {
                session_id,
                direction: "receive".to_string(),
                message: e.clone(),
                is_rejection: false,
            });
            return json_error(StatusCode::FORBIDDEN, &e, None);
        }

        let finalized_path = match fs_ops::finalize_file_non_overwrite_with_retry(&part_path, &final_path).await {
            Ok(p) => p,
            Err(e) => {
                fs_ops::remove_file_with_retry(&part_path).await;
                self.cleanup_upload_tracking(&session_id);
                self.sink.on_error(TransferErrorEvent {
                    session_id,
                    direction: "receive".to_string(),
                    message: e.clone(),
                    is_rejection: false,
                });
                return json_error(StatusCode::INTERNAL_SERVER_ERROR, &e, None);
            }
        };

        self.cleanup_upload_tracking(&session_id);
        tracker.emit_forced(
            &self.sink,
            &rel_display,
            0,
            file_size,
            TransferStatus::Completed,
        );
        self.sink.on_completed(TransferCompletedEvent {
            session_id,
            direction: "receive".to_string(),
            peer_name: client.info.device_label,
            file_count: 1,
            total_bytes: file_size,
            save_dir: Some(receive_dir.to_string_lossy().into_owned()),
        });

        let saved_name = finalized_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("uploaded");
        #[derive(Serialize)]
        struct UploadOkJson<'a> {
            ok: bool,
            saved_name: &'a str,
        }
        json_response(
            StatusCode::OK,
            &UploadOkJson {
                ok: true,
                saved_name,
            },
        )
    }

    fn cleanup_upload_tracking(&self, session_id: &str) {
        {
            let mut active = self
                .active_transfers
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            active.remove(session_id);
        }
        {
            let mut parts = self
                .active_part_paths
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            parts.remove(session_id);
        }
    }
}

struct DownloadStreamBody {
    file: Take<File>,
    buf: BytesMut,
    remaining: u64,
    total_len: u64,
    bytes_sent: u64,
    session_id: String,
    peer_name: String,
    file_name: String,
    is_probe: bool,
    should_emit_completed: bool,
    finished: bool,
    terminal_emitted: bool,
    tracker: ProgressTracker,
    sink: Arc<dyn TransferEventSink>,
    active_transfers: Arc<StdMutex<HashMap<String, ActiveTransferEntry>>>,
    stop_rx: watch::Receiver<bool>,
    cancel_rx: watch::Receiver<bool>,
    _active_guard: ActiveTaskGuard,
}

impl DownloadStreamBody {
    fn remove_active_entry(&self) {
        let mut guard = self
            .active_transfers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.remove(&self.session_id);
    }

    fn emit_completion(&mut self) {
        if self.terminal_emitted {
            return;
        }
        self.terminal_emitted = true;
        if !self.is_probe {
            self.tracker.emit_forced(
                &self.sink,
                &self.file_name,
                0,
                self.total_len,
                TransferStatus::Completed,
            );
            if self.should_emit_completed {
                self.sink.on_completed(TransferCompletedEvent {
                    session_id: self.session_id.clone(),
                    direction: "send".to_string(),
                    peer_name: self.peer_name.clone(),
                    file_count: 1,
                    total_bytes: self.total_len,
                    save_dir: None,
                });
            }
        }
    }

    fn emit_cancelled(&mut self) {
        if self.terminal_emitted {
            return;
        }
        self.terminal_emitted = true;
        if !self.is_probe {
            self.tracker.emit_forced(
                &self.sink,
                &self.file_name,
                0,
                self.bytes_sent,
                TransferStatus::Cancelled,
            );
        }
    }
}

impl Body for DownloadStreamBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<HttpFrame<Self::Data>, Self::Error>>> {
        if self.finished {
            return Poll::Ready(None);
        }

        if *self.stop_rx.borrow() || *self.cancel_rx.borrow() {
            self.finished = true;
            self.emit_cancelled();
            self.remove_active_entry();
            return Poll::Ready(Some(Err(std::io::Error::new(
                ErrorKind::Interrupted,
                "Mobile download cancelled",
            ))));
        }

        if self.remaining == 0 {
            self.finished = true;
            self.emit_completion();
            self.remove_active_entry();
            return Poll::Ready(None);
        }

        let this = self.as_mut().get_mut();
        this.buf.clear();
        let target_cap = this.remaining.clamp(1, CHUNK_SIZE as u64) as usize;
        if this.buf.capacity() < target_cap {
            this.buf.reserve(target_cap - this.buf.len());
        }

        match poll_read_buf(Pin::new(&mut this.file), cx, &mut this.buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(0)) => {
                this.finished = true;
                if this.bytes_sent == this.total_len {
                    this.emit_completion();
                    this.remove_active_entry();
                    Poll::Ready(None)
                } else {
                    if !this.terminal_emitted {
                        this.terminal_emitted = true;
                        if !this.is_probe {
                            this.sink.on_error(TransferErrorEvent {
                                session_id: this.session_id.clone(),
                                direction: "send".to_string(),
                                message: "File truncated before download completed".to_string(),
                                is_rejection: false,
                            });
                        }
                    }
                    this.remove_active_entry();
                    Poll::Ready(Some(Err(std::io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "Unexpected EOF reading shared file",
                    ))))
                }
            }
            Poll::Ready(Ok(n)) => {
                if *this.stop_rx.borrow() || *this.cancel_rx.borrow() {
                    this.finished = true;
                    this.emit_cancelled();
                    this.remove_active_entry();
                    return Poll::Ready(Some(Err(std::io::Error::new(
                        ErrorKind::Interrupted,
                        "Mobile download cancelled",
                    ))));
                }
                let data = this.buf.split().freeze();
                let n_u64 = n as u64;
                this.remaining = this.remaining.saturating_sub(n_u64);
                this.bytes_sent = this.bytes_sent.saturating_add(n_u64);
                if !this.is_probe {
                    this.tracker.record_bytes(n_u64);
                    this.tracker.maybe_emit(
                        &this.sink,
                        &this.file_name,
                        0,
                        this.bytes_sent,
                        TransferStatus::Transferring,
                    );
                }
                if this.remaining == 0 {
                    this.finished = true;
                    this.emit_completion();
                    this.remove_active_entry();
                }
                Poll::Ready(Some(Ok(HttpFrame::data(data))))
            }
            Poll::Ready(Err(e)) => {
                this.finished = true;
                if !this.terminal_emitted {
                    this.terminal_emitted = true;
                    if !this.is_probe {
                        this.sink.on_error(TransferErrorEvent {
                            session_id: this.session_id.clone(),
                            direction: "send".to_string(),
                            message: format!("Failed reading file: {e}"),
                            is_rejection: false,
                        });
                    }
                }
                this.remove_active_entry();
                Poll::Ready(Some(Err(e)))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.finished || self.remaining == 0
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        hyper::body::SizeHint::with_exact(self.remaining)
    }
}

impl Drop for DownloadStreamBody {
    fn drop(&mut self) {
        if !self.finished {
            self.emit_cancelled();
        }
        self.remove_active_entry();
    }
}

// ---------------------------------------------------------------------------
// Helpers: Security Headers, Host/Origin, Range, Cookie, Body Reading
// ---------------------------------------------------------------------------

fn client_status_str(status: MobileClientStatus) -> &'static str {
    match status {
        MobileClientStatus::Pending => "pending",
        MobileClientStatus::Approved => "approved",
        MobileClientStatus::Rejected => "rejected",
    }
}

async fn validate_host_header(
    state_lock: &RwLock<PortalState>,
    headers: &HeaderMap,
) -> Result<String, String> {
    let raw_host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| "Missing Host header".to_string())?;

    if raw_host.is_empty()
        || raw_host.chars().any(|c| c.is_whitespace() || c == '@' || c == '/')
    {
        return Err("Malformed Host header".to_string());
    }

    let (bound_port, selected_ip, cached_ifaces) = {
        let state = state_lock.read().await;
        if !state.active || state.port == 0 {
            return Err("Portal is inactive".to_string());
        }
        (
            state.port,
            state.selected_ip.clone(),
            state.interfaces.clone(),
        )
    };

    let (host_ip, host_port): (IpAddr, u16) = if let Ok(sock) = raw_host.parse::<SocketAddr>() {
        (sock.ip(), sock.port())
    } else if bound_port == 80 {
        let ip = raw_host
            .parse::<IpAddr>()
            .map_err(|_| "Host must be a literal IP address".to_string())?;
        (ip, 80)
    } else {
        return Err("Host header must include bound IP and port".to_string());
    };

    if host_port != bound_port {
        return Err("Host port mismatch".to_string());
    }

    if host_ip == IpAddr::V4(Ipv4Addr::LOCALHOST) {
        if cfg!(debug_assertions) || cfg!(test) {
            return Ok(raw_host.to_string());
        }
        return Err("Loopback Host disallowed in release".to_string());
    }

    let IpAddr::V4(v4) = host_ip else {
        return Err("IPv6 Host not supported".to_string());
    };
    let ip_str = v4.to_string();
    if ip_str == selected_ip || cached_ifaces.iter().any(|i| i.ip == ip_str) {
        return Ok(raw_host.to_string());
    }

    let live_ifaces = list_usable_lan_interfaces();
    if live_ifaces.iter().any(|i| i.ip == ip_str) {
        return Ok(raw_host.to_string());
    }

    Err("Host IP does not match an active local interface".to_string())
}

fn validate_origin_header(headers: &HeaderMap, host_header: &str) -> Result<(), String> {
    let Some(origin_hdr) = headers.get(header::ORIGIN) else {
        return Ok(());
    };
    let origin = origin_hdr
        .to_str()
        .map_err(|_| "Invalid Origin header".to_string())?;
    let expected = format!("http://{host_header}");
    if origin != expected {
        return Err("Cross-origin POST rejected".to_string());
    }
    Ok(())
}

fn check_auth_lockout(
    map: &mut HashMap<IpAddr, AuthRateLimitEntry>,
    peer_ip: IpAddr,
) -> Option<u64> {
    let entry = map.get_mut(&peer_ip)?;
    let now = Instant::now();
    if let Some(until) = entry.locked_until {
        if now < until {
            let secs = until.saturating_duration_since(now).as_secs().max(1);
            return Some(secs);
        }
        entry.locked_until = None;
        entry.failures = 0;
        entry.window_started = now;
    }
    None
}

fn rate_limited_response() -> Response<RespBody> {
    let mut resp = json_error(
        StatusCode::TOO_MANY_REQUESTS,
        "Too many failed authentication attempts",
        Some("unauthorized"),
    );
    resp.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
    resp
}

fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    for val in headers.get_all(header::COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let trimmed = pair.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim() == SESSION_COOKIE_NAME {
                    let tok = v.trim();
                    if !tok.is_empty() {
                        return Some(tok.to_string());
                    }
                }
            }
        }
    }
    None
}

fn extract_query_param(query: Option<&str>, key: &str) -> Option<String> {
    let q = query?;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                if let Ok(decoded) = percent_decode_str(v).decode_utf8() {
                    let s = decoded.trim();
                    if !s.is_empty() {
                        return Some(s.to_string());
                    }
                }
            }
        }
    }
    None
}

fn parse_device_label(user_agent: Option<&str>) -> String {
    let raw = user_agent.unwrap_or("");
    let label = if raw.contains("iPhone") {
        "iPhone"
    } else if raw.contains("iPad") {
        "iPad"
    } else if raw.contains("Android") {
        "Android"
    } else if raw.contains("Windows") {
        "Windows Browser"
    } else if raw.contains("Macintosh") {
        "Mac Browser"
    } else if raw.contains("Linux") {
        "Linux Browser"
    } else {
        "Perangkat Ponsel"
    };
    sanitize_display_name(label, "Perangkat Ponsel", 48)
}

enum RangeParseResult {
    None,
    Satisfiable { start: u64, end: u64 },
    Unsatisfiable,
}

fn parse_single_byte_range(range_hdr: Option<&str>, file_size: u64) -> RangeParseResult {
    let Some(raw) = range_hdr else {
        return RangeParseResult::None;
    };
    let trimmed = raw.trim();
    let Some(spec) = trimmed.strip_prefix("bytes=") else {
        return RangeParseResult::Unsatisfiable;
    };
    if spec.contains(',') || file_size == 0 {
        return RangeParseResult::Unsatisfiable;
    }
    let Some((start_s, end_s)) = spec.split_once('-') else {
        return RangeParseResult::Unsatisfiable;
    };
    let start_s = start_s.trim();
    let end_s = end_s.trim();

    if start_s.is_empty() {
        let Ok(suffix) = end_s.parse::<u64>() else {
            return RangeParseResult::Unsatisfiable;
        };
        if suffix == 0 {
            return RangeParseResult::Unsatisfiable;
        }
        let start = file_size.saturating_sub(suffix);
        return RangeParseResult::Satisfiable {
            start,
            end: file_size - 1,
        };
    }

    let Ok(start) = start_s.parse::<u64>() else {
        return RangeParseResult::Unsatisfiable;
    };
    if start >= file_size {
        return RangeParseResult::Unsatisfiable;
    }

    let end = if end_s.is_empty() {
        file_size - 1
    } else {
        let Ok(parsed_end) = end_s.parse::<u64>() else {
            return RangeParseResult::Unsatisfiable;
        };
        if parsed_end < start {
            return RangeParseResult::Unsatisfiable;
        }
        parsed_end.min(file_size - 1)
    };

    RangeParseResult::Satisfiable { start, end }
}

fn format_content_disposition(filename: &str) -> String {
    let ascii_fallback: String = filename
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() && !matches!(c, '"' | '\\' | '/' | ';') {
                c
            } else if c == ' ' {
                ' '
            } else {
                '_'
            }
        })
        .collect();
    let ascii_clean = ascii_fallback.trim();
    let fallback = if ascii_clean.is_empty() {
        "download.bin"
    } else {
        ascii_clean
    };
    let utf8_encoded = utf8_percent_encode(filename, RFC5987_ENCODE_SET).to_string();
    format!("attachment; filename=\"{fallback}\"; filename*=UTF-8''{utf8_encoded}")
}

fn apply_common_security_headers(headers: &mut HeaderMap) {
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate, private"),
    );
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
}

fn apply_download_headers(
    headers: &mut HeaderMap,
    content_disposition: &str,
    content_length: u64,
    content_range: Option<&str>,
) {
    apply_common_security_headers(headers);
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("sandbox"),
    );
    if let Ok(hv) = HeaderValue::from_str(content_disposition) {
        headers.insert(header::CONTENT_DISPOSITION, hv);
    }
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Ok(hv) = HeaderValue::from_str(&content_length.to_string()) {
        headers.insert(header::CONTENT_LENGTH, hv);
    }
    if let Some(cr) = content_range {
        if let Ok(hv) = HeaderValue::from_str(cr) {
            headers.insert(header::CONTENT_RANGE, hv);
        }
    }
}

fn empty_body() -> RespBody {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed()
}

fn full_body(bytes: impl Into<Bytes>) -> RespBody {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed()
}

fn html_response(html: &'static str) -> Response<RespBody> {
    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .body(full_body(Bytes::from_static(html.as_bytes())))
        .unwrap();
    apply_common_security_headers(resp.headers_mut());
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(PORTAL_CSP),
    );
    resp
}

fn json_response<T: Serialize>(status: StatusCode, payload: &T) -> Response<RespBody> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = Response::builder()
        .status(status)
        .body(full_body(body))
        .unwrap();
    apply_common_security_headers(resp.headers_mut());
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    resp
}

fn json_error(status: StatusCode, message: &str, status_field: Option<&str>) -> Response<RespBody> {
    json_response(
        status,
        &ErrorJson {
            error: message,
            status: status_field,
        },
    )
}

async fn read_bounded_body(mut body: Incoming, max_bytes: usize) -> Result<Vec<u8>, StatusCode> {
    let mut out = Vec::with_capacity(1024.min(max_bytes));
    while let Some(frame_res) = tokio::time::timeout(IDLE_READ_TIMEOUT, body.frame())
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
    {
        let frame = frame_res.map_err(|_| StatusCode::BAD_REQUEST)?;
        if let Ok(data) = frame.into_data() {
            if out.len().saturating_add(data.len()) > max_bytes {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(out)
}

fn is_disk_full_io(err: &std::io::Error) -> bool {
    #[cfg(windows)]
    {
        if matches!(err.raw_os_error(), Some(112) | Some(39)) {
            return true;
        }
    }
    matches!(err.kind(), ErrorKind::StorageFull) || matches!(err.raw_os_error(), Some(28))
}

// ---------------------------------------------------------------------------
// Integration Tests (Loopback HTTP/1.1 + Zero-RAM Streaming + Hardening)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::super::TransferProgressEvent;
    use super::*;
    use crate::crypto::DeviceIdentity;
    use crate::protocol::STAGING_DIR_NAME;
    use crate::session_store::SessionStore;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct MobileTestSink {
        completed: StdMutex<Vec<TransferCompletedEvent>>,
        errors: StdMutex<Vec<TransferErrorEvent>>,
        progress: StdMutex<Vec<TransferProgressEvent>>,
    }

    impl MobileTestSink {
        fn new() -> Self {
            Self {
                completed: StdMutex::new(Vec::new()),
                errors: StdMutex::new(Vec::new()),
                progress: StdMutex::new(Vec::new()),
            }
        }
    }

    impl TransferEventSink for MobileTestSink {
        fn on_incoming_request(&self, _event: super::super::IncomingTransferRequestEvent) {}
        fn on_progress(&self, event: TransferProgressEvent) {
            self.progress.lock().unwrap().push(event);
        }
        fn on_completed(&self, event: TransferCompletedEvent) {
            self.completed.lock().unwrap().push(event);
        }
        fn on_error(&self, event: TransferErrorEvent) {
            self.errors.lock().unwrap().push(event);
        }
    }

    struct RawHttpResponse {
        status: u16,
        headers: HashMap<String, String>,
        body: Vec<u8>,
    }

    impl RawHttpResponse {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .get(&name.to_ascii_lowercase())
                .map(String::as_str)
        }

        fn cookie_value(&self, cookie_name: &str) -> Option<String> {
            let set_cookie = self.header("set-cookie")?;
            for part in set_cookie.split(';') {
                let trimmed = part.trim();
                if let Some((k, v)) = trimmed.split_once('=') {
                    if k.trim() == cookie_name {
                        return Some(v.trim().to_string());
                    }
                }
            }
            None
        }
    }

    async fn send_raw_http(
        port: u16,
        method: &str,
        target: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) -> RawHttpResponse {
        let mut stream = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port)))
            .await
            .unwrap();

        let mut has_host = false;
        let mut has_cl = false;
        let mut req_str = format!("{method} {target} HTTP/1.1\r\n");
        for (k, v) in extra_headers {
            if k.eq_ignore_ascii_case("host") {
                has_host = true;
            }
            if k.eq_ignore_ascii_case("content-length") {
                has_cl = true;
            }
            req_str.push_str(&format!("{k}: {v}\r\n"));
        }
        if !has_host {
            req_str.push_str(&format!("Host: 127.0.0.1:{port}\r\n"));
        }
        if !has_cl && !body.is_empty() {
            req_str.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req_str.push_str("Connection: close\r\n\r\n");

        stream.write_all(req_str.as_bytes()).await.unwrap();
        if !body.is_empty() {
            stream.write_all(body).await.unwrap();
        }
        stream.flush().await.unwrap();

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        parse_raw_http_response(&raw)
    }

    fn parse_raw_http_response(raw: &[u8]) -> RawHttpResponse {
        let sep = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("valid HTTP response headers");
        let head_str = String::from_utf8_lossy(&raw[..sep]);
        let mut lines = head_str.split("\r\n");
        let status_line = lines.next().expect("status line");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .expect("status code")
            .parse()
            .expect("numeric status");

        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        let rest = &raw[sep + 4..];
        let body = if headers
            .get("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
        {
            decode_chunked_body(rest)
        } else {
            rest.to_vec()
        };

        RawHttpResponse {
            status,
            headers,
            body,
        }
    }

    fn decode_chunked_body(mut data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        while let Some(pos) = data.windows(2).position(|w| w == b"\r\n") {
            let len_str = std::str::from_utf8(&data[..pos]).unwrap().trim();
            let size = usize::from_str_radix(len_str, 16).unwrap_or(0);
            data = &data[pos + 2..];
            if size == 0 {
                break;
            }
            out.extend_from_slice(&data[..size]);
            data = &data[size + 2..];
        }
        out
    }

    fn extract_qr_token(url: &str) -> String {
        url.split("#t=").nth(1).unwrap().to_string()
    }

    fn build_test_manager(receive_dir: PathBuf) -> (Arc<MobilePortalManager>, Arc<MobileTestSink>, TempDirGuard) {
        let id_dir = TempDirGuard::new("ft_mob_id");
        let identity = DeviceIdentity::load_or_create_in(id_dir.0.clone()).unwrap();
        let store = Arc::new(SessionStore::new(&identity.data_dir, identity.store_key).unwrap());
        let tm = Arc::new(TransferManager::new(receive_dir, false, identity, store).unwrap());
        let sink = Arc::new(MobileTestSink::new());
        let mgr = Arc::new(MobilePortalManager::new(
            "Test-PC".to_string(),
            tm,
            Arc::clone(&sink) as Arc<dyn TransferEventSink>,
            Arc::new(|_| {}),
        ));
        (mgr, sink, id_dir)
    }

    #[tokio::test]
    async fn auth_rejects_bad_tokens_and_rate_limits_429() {
        let recv = TempDirGuard::new("ft_mob_recv_auth");
        let (mgr, _sink, _id_dir) = build_test_manager(recv.0.clone());

        let snap = mgr.start(None).await.unwrap();
        assert!(snap.active);
        let port = snap.port;

        // DNS rebinding guard: external Host rejected
        let evil_host = send_raw_http(
            port,
            "GET",
            "/",
            &[("Host", &format!("evil.attacker.com:{port}"))],
            b"",
        )
        .await;
        assert_eq!(evil_host.status, 403);

        // Missing/empty token rejected (attempt 1)
        let r1 = send_raw_http(
            port,
            "POST",
            "/api/auth",
            &[("Content-Type", "application/json")],
            br#"{"token":""}"#,
        )
        .await;
        assert_eq!(r1.status, 401);

        // Bad tokens (attempts 2..=4 -> 401, attempt 5 -> 429 lockout)
        for attempt in 2..=5 {
            let r = send_raw_http(
                port,
                "POST",
                "/api/auth",
                &[("Content-Type", "application/json")],
                br#"{"token":"wrong-token"}"#,
            )
            .await;
            if attempt < 5 {
                assert_eq!(r.status, 401);
            } else {
                assert_eq!(r.status, 429);
            }
        }

        // Subsequent request with even the valid token is blocked during 60s lockout
        let valid_tok = extract_qr_token(&snap.url);
        let body = serde_json::to_vec(&serde_json::json!({ "token": valid_tok })).unwrap();
        let locked = send_raw_http(
            port,
            "POST",
            "/api/auth",
            &[("Content-Type", "application/json")],
            &body,
        )
        .await;
        assert_eq!(locked.status, 429);

        mgr.shutdown().await;
    }

    #[tokio::test]
    async fn approval_manifest_download_range_and_head() {
        let recv = TempDirGuard::new("ft_mob_recv_dl");
        let share = TempDirGuard::new("ft_mob_share_dl");
        let sample_path = share.0.join("hello.txt");
        let content = b"0123456789ABCDEF";
        std::fs::write(&sample_path, content).unwrap();

        let (mgr, sink, _id_dir) = build_test_manager(recv.0.clone());
        let snap = mgr.start(None).await.unwrap();
        let port = snap.port;
        let token = extract_qr_token(&snap.url);

        mgr.set_shared_paths(vec![sample_path.to_string_lossy().into_owned()])
            .await
            .unwrap();

        // Auth -> Pending
        let auth_body = serde_json::to_vec(&serde_json::json!({ "token": token })).unwrap();
        let auth_resp = send_raw_http(
            port,
            "POST",
            "/api/auth",
            &[("Content-Type", "application/json")],
            &auth_body,
        )
        .await;
        assert_eq!(auth_resp.status, 200);
        let auth_json: serde_json::Value = serde_json::from_slice(&auth_resp.body).unwrap();
        assert_eq!(auth_json["status"], "pending");
        let cookie_val = auth_resp.cookie_value(SESSION_COOKIE_NAME).unwrap();
        let cookie_hdr = format!("{SESSION_COOKIE_NAME}={cookie_val}");

        // Manifest blocked while pending
        let blocked_manifest =
            send_raw_http(port, "GET", "/api/manifest", &[("Cookie", &cookie_hdr)], b"").await;
        assert_eq!(blocked_manifest.status, 403);

        // PC approves client
        let status_snap = mgr.status().await;
        assert_eq!(status_snap.clients.len(), 1);
        let client_id = status_snap.clients[0].client_id.clone();
        mgr.respond_client(&client_id, true).await.unwrap();

        // Manifest now allowed
        let manifest_resp =
            send_raw_http(port, "GET", "/api/manifest", &[("Cookie", &cookie_hdr)], b"").await;
        assert_eq!(manifest_resp.status, 200);
        let manifest_json: serde_json::Value = serde_json::from_slice(&manifest_resp.body).unwrap();
        assert_eq!(manifest_json["files"][0]["name"], "hello.txt");
        assert_eq!(manifest_json["files"][0]["size"], content.len() as u64);

        // Full GET
        let full_resp =
            send_raw_http(port, "GET", "/api/files/0", &[("Cookie", &cookie_hdr)], b"").await;
        assert_eq!(full_resp.status, 200);
        assert_eq!(full_resp.body, content);
        assert_eq!(
            full_resp.header("content-security-policy"),
            Some("sandbox")
        );
        assert_eq!(full_resp.header("x-content-type-options"), Some("nosniff"));

        // Range 206
        let range_resp = send_raw_http(
            port,
            "GET",
            "/api/files/0",
            &[("Cookie", &cookie_hdr), ("Range", "bytes=5-9")],
            b"",
        )
        .await;
        assert_eq!(range_resp.status, 206);
        assert_eq!(range_resp.body, &content[5..=9]);
        assert_eq!(range_resp.header("content-range"), Some("bytes 5-9/16"));

        // Unsatisfiable range -> 416
        let bad_range = send_raw_http(
            port,
            "GET",
            "/api/files/0",
            &[("Cookie", &cookie_hdr), ("Range", "bytes=99-120")],
            b"",
        )
        .await;
        assert_eq!(bad_range.status, 416);

        // HEAD request
        let head_resp =
            send_raw_http(port, "HEAD", "/api/files/0", &[("Cookie", &cookie_hdr)], b"").await;
        assert_eq!(head_resp.status, 200);
        assert!(head_resp.body.is_empty());
        assert_eq!(head_resp.header("content-length"), Some("16"));

        // Only the full GET should have emitted TransferCompletedEvent (not probe range or HEAD)
        {
            let completed = sink.completed.lock().unwrap();
            assert_eq!(completed.len(), 1);
            assert_eq!(completed[0].direction, "send");
            assert!(completed[0].session_id.starts_with("mob-dl-"));
        }

        mgr.shutdown().await;
    }

    #[tokio::test]
    async fn upload_streams_renames_duplicates_blocks_traversal_and_cleans_aborted_part() {
        let recv = TempDirGuard::new("ft_mob_recv_ul");
        let (mgr, sink, _id_dir) = build_test_manager(recv.0.clone());

        mgr.set_auto_accept_uploads(true).await;
        let snap = mgr.start(None).await.unwrap();
        let port = snap.port;
        let token = extract_qr_token(&snap.url);

        // Auth + Approve
        let auth_body = serde_json::to_vec(&serde_json::json!({ "token": token })).unwrap();
        let auth_resp = send_raw_http(
            port,
            "POST",
            "/api/auth",
            &[("Content-Type", "application/json")],
            &auth_body,
        )
        .await;
        let auth_json: serde_json::Value = serde_json::from_slice(&auth_resp.body).unwrap();
        let csrf = auth_json["csrf_token"].as_str().unwrap().to_string();
        let cookie_val = auth_resp.cookie_value(SESSION_COOKIE_NAME).unwrap();
        let cookie_hdr = format!("{SESSION_COOKIE_NAME}={cookie_val}");

        let client_id = mgr.status().await.clients[0].client_id.clone();
        mgr.respond_client(&client_id, true).await.unwrap();

        // 1. Valid streaming upload
        let payload = b"hello from mobile phone!";
        let size_str = payload.len().to_string();
        let up1 = send_raw_http(
            port,
            "POST",
            "/api/upload",
            &[
                ("Cookie", &cookie_hdr),
                ("X-FT-CSRF", &csrf),
                ("X-File-Name", "photo.jpg"),
                ("X-File-Size", &size_str),
            ],
            payload,
        )
        .await;
        assert_eq!(up1.status, 200);
        assert_eq!(std::fs::read(recv.0.join("photo.jpg")).unwrap(), payload);

        // 2. Duplicate upload -> non-overwrite rename to photo (1).jpg
        let payload2 = b"second upload same name!";
        let size_str2 = payload2.len().to_string();
        let up2 = send_raw_http(
            port,
            "POST",
            "/api/upload",
            &[
                ("Cookie", &cookie_hdr),
                ("X-FT-CSRF", &csrf),
                ("X-File-Name", "photo.jpg"),
                ("X-File-Size", &size_str2),
            ],
            payload2,
        )
        .await;
        assert_eq!(up2.status, 200);
        assert_eq!(std::fs::read(recv.0.join("photo.jpg")).unwrap(), payload);
        assert_eq!(
            std::fs::read(recv.0.join("photo (1).jpg")).unwrap(),
            payload2
        );

        // 3. Traversal filename rejected
        let bad_trav = send_raw_http(
            port,
            "POST",
            "/api/upload",
            &[
                ("Cookie", &cookie_hdr),
                ("X-FT-CSRF", &csrf),
                ("X-File-Name", "..%2Fevil.txt"),
                ("X-File-Size", "4"),
            ],
            b"evil",
        )
        .await;
        assert_eq!(bad_trav.status, 400);

        // 4. Cross-origin POST rejected
        let bad_origin = send_raw_http(
            port,
            "POST",
            "/api/upload",
            &[
                ("Cookie", &cookie_hdr),
                ("X-FT-CSRF", &csrf),
                ("Origin", "http://evil.example"),
                ("X-File-Name", "ok.txt"),
                ("X-File-Size", "2"),
            ],
            b"ok",
        )
        .await;
        assert_eq!(bad_origin.status, 403);

        // 5. Aborted / truncated upload removes .part from .ft-tmp/
        {
            let mut stream = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port)))
                .await
                .unwrap();
            let req_head = format!(
                "POST /api/upload HTTP/1.1\r\n\
                 Host: 127.0.0.1:{port}\r\n\
                 Cookie: {cookie_hdr}\r\n\
                 X-FT-CSRF: {csrf}\r\n\
                 X-File-Name: partial.bin\r\n\
                 X-File-Size: 1000\r\n\
                 Content-Length: 1000\r\n\
                 Connection: close\r\n\r\n"
            );
            stream.write_all(req_head.as_bytes()).await.unwrap();
            stream.write_all(b"partial-data").await.unwrap();
            stream.flush().await.unwrap();
            drop(stream);
        }

        // Wait briefly for server task to detect EOF and unlink .part
        tokio::time::sleep(Duration::from_millis(150)).await;
        let staging_dir = recv.0.join(STAGING_DIR_NAME);
        if staging_dir.exists() {
            let entries: Vec<_> = std::fs::read_dir(&staging_dir)
                .unwrap()
                .filter_map(Result::ok)
                .collect();
            assert!(
                entries.is_empty(),
                "staging dir should have no leftover .part files, found: {entries:?}"
            );
        }
        assert!(!recv.0.join("partial.bin").exists());

        // Revoke client -> subsequent upload blocked with 403
        mgr.revoke_client(&client_id).await.unwrap();
        let after_revoke = send_raw_http(
            port,
            "POST",
            "/api/upload",
            &[
                ("Cookie", &cookie_hdr),
                ("X-FT-CSRF", &csrf),
                ("X-File-Name", "after.txt"),
                ("X-File-Size", "2"),
            ],
            b"hi",
        )
        .await;
        assert_eq!(after_revoke.status, 403);

        {
            let completed = sink.completed.lock().unwrap();
            assert_eq!(completed.len(), 2);
            assert!(completed.iter().all(|c| c.session_id.starts_with("mob-ul-")));
        }

        mgr.shutdown().await;
    }

    #[tokio::test]
    async fn upload_batch_approval_flow_and_portal_security_headers() {
        let recv = TempDirGuard::new("ft_mob_recv_batch");
        let (mgr, _sink, _id_dir) = build_test_manager(recv.0.clone());

        let snap = mgr.start(None).await.unwrap();
        let port = snap.port;
        let token = extract_qr_token(&snap.url);

        // Verify GET / HTML & security headers
        let index_resp = send_raw_http(port, "GET", "/", &[], b"").await;
        assert_eq!(index_resp.status, 200);
        assert_eq!(index_resp.header("content-security-policy"), Some(PORTAL_CSP));
        assert_eq!(index_resp.header("x-content-type-options"), Some("nosniff"));
        assert_eq!(index_resp.header("referrer-policy"), Some("no-referrer"));
        assert!(String::from_utf8_lossy(&index_resp.body).contains("FastTransfer"));

        // Invalid IP rejected by set_selected_ip
        assert!(mgr.set_selected_ip("203.0.113.5".to_string()).await.is_err());

        // Auth + Approve client (auto_accept_uploads remains false)
        let auth_body = serde_json::to_vec(&serde_json::json!({ "token": token })).unwrap();
        let auth_resp = send_raw_http(
            port,
            "POST",
            "/api/auth",
            &[("Content-Type", "application/json")],
            &auth_body,
        )
        .await;
        let auth_json: serde_json::Value = serde_json::from_slice(&auth_resp.body).unwrap();
        let csrf = auth_json["csrf_token"].as_str().unwrap().to_string();
        let cookie_val = auth_resp.cookie_value(SESSION_COOKIE_NAME).unwrap();
        let cookie_hdr = format!("{SESSION_COOKIE_NAME}={cookie_val}");

        let client_id = mgr.status().await.clients[0].client_id.clone();
        mgr.respond_client(&client_id, true).await.unwrap();

        // Upload without approved batch is blocked (403)
        let no_batch = send_raw_http(
            port,
            "POST",
            "/api/upload",
            &[
                ("Cookie", &cookie_hdr),
                ("X-FT-CSRF", &csrf),
                ("X-File-Name", "doc.txt"),
                ("X-File-Size", "4"),
            ],
            b"test",
        )
        .await;
        assert_eq!(no_batch.status, 403);

        // Request batch approval
        let batch_req = serde_json::to_vec(&serde_json::json!({
            "batch_id": "batch_001",
            "files": [{ "name": "doc.txt", "size": 4 }]
        }))
        .unwrap();
        let batch_post = send_raw_http(
            port,
            "POST",
            "/api/upload-batch",
            &[
                ("Content-Type", "application/json"),
                ("Cookie", &cookie_hdr),
                ("X-FT-CSRF", &csrf),
            ],
            &batch_req,
        )
        .await;
        assert_eq!(batch_post.status, 200);
        let batch_json: serde_json::Value = serde_json::from_slice(&batch_post.body).unwrap();
        assert_eq!(batch_json["status"], "pending");
        assert_eq!(mgr.status().await.pending_upload_batches.len(), 1);

        // Approve batch on PC
        let after_approve = mgr.respond_upload_batch("batch_001", true).await.unwrap();
        assert!(after_approve.pending_upload_batches.is_empty());

        // Phone polls GET /api/upload-batch?batch_id=batch_001
        let batch_poll = send_raw_http(
            port,
            "GET",
            "/api/upload-batch?batch_id=batch_001",
            &[("Cookie", &cookie_hdr)],
            b"",
        )
        .await;
        assert_eq!(batch_poll.status, 200);
        let poll_json: serde_json::Value = serde_json::from_slice(&batch_poll.body).unwrap();
        assert_eq!(poll_json["status"], "approved");

        // Upload with approved X-Upload-Batch succeeds
        let ok_upload = send_raw_http(
            port,
            "POST",
            "/api/upload",
            &[
                ("Cookie", &cookie_hdr),
                ("X-FT-CSRF", &csrf),
                ("X-Upload-Batch", "batch_001"),
                ("X-File-Name", "doc.txt"),
                ("X-File-Size", "4"),
            ],
            b"test",
        )
        .await;
        assert_eq!(ok_upload.status, 200);
        assert_eq!(std::fs::read(recv.0.join("doc.txt")).unwrap(), b"test");

        mgr.shutdown().await;
    }

    #[tokio::test]
    async fn text_sync_endpoints_auth_validation_rate_limit_and_revoke() {
        let recv = TempDirGuard::new("ft_mob_recv_text");
        let (mgr, _sink, _id_dir) = build_test_manager(recv.0.clone());

        let incoming_log: Arc<StdMutex<Vec<MobileIncomingText>>> =
            Arc::new(StdMutex::new(Vec::new()));
        let log_clone = Arc::clone(&incoming_log);
        mgr.set_text_handler(Arc::new(move |ev| {
            log_clone.lock().unwrap().push(ev);
        }));

        let snap = mgr.start(None).await.unwrap();
        let port = snap.port;
        let token = extract_qr_token(&snap.url);

        // Auth -> Pending
        let auth_body = serde_json::to_vec(&serde_json::json!({ "token": token })).unwrap();
        let auth_resp = send_raw_http(
            port,
            "POST",
            "/api/auth",
            &[("Content-Type", "application/json")],
            &auth_body,
        )
        .await;
        assert_eq!(auth_resp.status, 200);
        let auth_json: serde_json::Value = serde_json::from_slice(&auth_resp.body).unwrap();
        let csrf = auth_json["csrf_token"].as_str().unwrap().to_string();
        let cookie_val = auth_resp.cookie_value(SESSION_COOKIE_NAME).unwrap();
        let cookie_hdr = format!("{SESSION_COOKIE_NAME}={cookie_val}");

        // 1. GET/POST /api/text blocked (403) before PC approval
        let pre_get = send_raw_http(port, "GET", "/api/text", &[("Cookie", &cookie_hdr)], b"").await;
        assert_eq!(pre_get.status, 403);
        let pre_post = send_raw_http(
            port,
            "POST",
            "/api/text",
            &[
                ("Content-Type", "application/json"),
                ("Cookie", &cookie_hdr),
                ("X-FT-CSRF", &csrf),
            ],
            br#"{"message_id":"m0","text":"halo"}"#,
        )
        .await;
        assert_eq!(pre_post.status, 403);

        // Approve client on PC
        let client_id = mgr.status().await.clients[0].client_id.clone();
        mgr.respond_client(&client_id, true).await.unwrap();

        // 2. POST /api/text stores "from_phone" & fires callback
        let post_ok = send_raw_http(
            port,
            "POST",
            "/api/text",
            &[
                ("Content-Type", "application/json"),
                ("Cookie", &cookie_hdr),
                ("X-FT-CSRF", &csrf),
            ],
            br#"{"message_id":"m1","text":"Halo PC!"}"#,
        )
        .await;
        assert_eq!(post_ok.status, 200);
        let post_json: serde_json::Value = serde_json::from_slice(&post_ok.body).unwrap();
        assert_eq!(post_json["message"]["seq"], 1);
        assert_eq!(post_json["message"]["id"], "m1");
        assert_eq!(post_json["message"]["direction"], "from_phone");
        assert_eq!(post_json["message"]["text"], "Halo PC!");

        {
            let logged = incoming_log.lock().unwrap();
            assert_eq!(logged.len(), 1);
            assert_eq!(logged[0].client_id, client_id);
            assert_eq!(logged[0].message_id, "m1");
            assert_eq!(logged[0].text, "Halo PC!");
        }

        // 3. send_text_to_client delivers "from_pc"
        mgr.send_text_to_client(
            &client_id,
            "pc-1".to_string(),
            "Halo HP!".to_string(),
            1_700_000_123,
        )
        .await
        .unwrap();

        // 4. GET /api/text?since_seq=... returns incremental updates
        let get_all =
            send_raw_http(port, "GET", "/api/text?since_seq=0", &[("Cookie", &cookie_hdr)], b"")
                .await;
        assert_eq!(get_all.status, 200);
        let get_all_json: serde_json::Value = serde_json::from_slice(&get_all.body).unwrap();
        assert_eq!(get_all_json["latest_seq"], 2);
        assert_eq!(get_all_json["messages"].as_array().unwrap().len(), 2);
        assert_eq!(get_all_json["messages"][0]["direction"], "from_phone");
        assert_eq!(get_all_json["messages"][1]["direction"], "from_pc");
        assert_eq!(get_all_json["messages"][1]["id"], "pc-1");

        let get_inc =
            send_raw_http(port, "GET", "/api/text?since_seq=1", &[("Cookie", &cookie_hdr)], b"")
                .await;
        assert_eq!(get_inc.status, 200);
        let get_inc_json: serde_json::Value = serde_json::from_slice(&get_inc.body).unwrap();
        assert_eq!(get_inc_json["latest_seq"], 2);
        assert_eq!(get_inc_json["messages"].as_array().unwrap().len(), 1);
        assert_eq!(get_inc_json["messages"][0]["seq"], 2);
        assert_eq!(get_inc_json["messages"][0]["text"], "Halo HP!");

        // 5. 400 rejects blank and >10,000 chars
        let blank_resp = send_raw_http(
            port,
            "POST",
            "/api/text",
            &[
                ("Content-Type", "application/json"),
                ("Cookie", &cookie_hdr),
                ("X-FT-CSRF", &csrf),
            ],
            br#"{"message_id":"m-blank","text":"   \n\t  "}"#,
        )
        .await;
        assert_eq!(blank_resp.status, 400);

        let too_long_body = serde_json::to_vec(&serde_json::json!({
            "message_id": "m-long",
            "text": "a".repeat(10_001)
        }))
        .unwrap();
        let long_resp = send_raw_http(
            port,
            "POST",
            "/api/text",
            &[
                ("Content-Type", "application/json"),
                ("Cookie", &cookie_hdr),
                ("X-FT-CSRF", &csrf),
            ],
            &too_long_body,
        )
        .await;
        assert_eq!(long_resp.status, 400);

        // 6. 429 rate-limits burst >10 in 5s (note: 3 valid POSTs already sent? Wait: 1 valid + 2 invalid 400s = 3 recorded)
        // Send until we hit 429 (max 10 in 5s total, so within 10 more POSTs we must see 429).
        let mut hit_429 = false;
        for i in 0..10 {
            let body = serde_json::to_vec(&serde_json::json!({
                "message_id": format!("burst-{i}"),
                "text": format!("burst {i}")
            }))
            .unwrap();
            let resp = send_raw_http(
                port,
                "POST",
                "/api/text",
                &[
                    ("Content-Type", "application/json"),
                    ("Cookie", &cookie_hdr),
                    ("X-FT-CSRF", &csrf),
                ],
                &body,
            )
            .await;
            if resp.status == 429 {
                hit_429 = true;
                break;
            }
            assert_eq!(resp.status, 200);
        }
        assert!(hit_429, "expected 429 rate limit after burst >10 in 5s");

        // 7. revoke_client wipes messages and causes subsequent GET/POST /api/text to return 403
        mgr.revoke_client(&client_id).await.unwrap();
        let after_revoke_get =
            send_raw_http(port, "GET", "/api/text", &[("Cookie", &cookie_hdr)], b"").await;
        assert_eq!(after_revoke_get.status, 403);
        let after_revoke_post = send_raw_http(
            port,
            "POST",
            "/api/text",
            &[
                ("Content-Type", "application/json"),
                ("Cookie", &cookie_hdr),
                ("X-FT-CSRF", &csrf),
            ],
            br#"{"message_id":"m-after","text":"after revoke"}"#,
        )
        .await;
        assert_eq!(after_revoke_post.status, 403);

        // send_text_to_client also fails after revoke
        assert!(mgr
            .send_text_to_client(&client_id, "pc-2".to_string(), "blocked".to_string(), 1)
            .await
            .is_err());

        mgr.shutdown().await;
    }
}
