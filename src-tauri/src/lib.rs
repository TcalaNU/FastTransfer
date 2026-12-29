//! FastTransfer v2 backend — Tauri v2 state, IPC commands, and event bridge.
//!
//! Created by TcalaNU (https://github.com/TcalaNU)

pub mod crypto;
pub mod discovery;
pub mod protocol;
pub mod session_store;
pub mod text_chat;
pub mod transfer;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tauri::{Emitter, Manager, RunEvent, WindowEvent};
use tauri_plugin_dialog::DialogExt;
use tokio::sync::{watch, RwLock};

use crate::discovery::{
    now_unix_secs, DiscoveryHandle, DiscoveryStatusEvent, LocalDeviceInfo, PeerEntry, PeerInfo,
};
use crate::text_chat::{TextChatSnapshot, TextChatStore, TextDeviceKind};
use crate::transfer::mobile::{MobilePortalManager, MobilePortalStatusSnapshot};
use crate::transfer::{
    is_windows_reparse_or_symlink_path, to_long_path, IncomingTextEvent,
    IncomingTransferRequestEvent, TransferCompletedEvent, TransferErrorEvent, TransferEventSink,
    TransferManager, TransferProgressEvent, TransferStatus,
};

const MAX_ALLOWED_PATHS: usize = 50_000;
const MAX_ACTIVE_TRANSFER_SNAPSHOTS: usize = 128;

#[derive(Default)]
pub struct AllowedPathsStore {
    set: HashSet<PathBuf>,
    order: VecDeque<PathBuf>,
}

impl AllowedPathsStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, path: PathBuf) {
        if self.set.contains(&path) {
            return;
        }
        while self.set.len() >= MAX_ALLOWED_PATHS {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            } else {
                self.set.clear();
                break;
            }
        }
        self.set.insert(path.clone());
        self.order.push_back(path);
    }

    pub fn contains(&self, path: &Path) -> bool {
        self.set.contains(path)
    }

    pub fn len(&self) -> usize {
        self.set.len()
    }

    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DroppedItemInfo {
    pub path: String,
    pub is_dir: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotResponse<T> {
    pub seq: u64,
    pub items: Vec<T>,
}

pub type ActiveTransferMap =
    Arc<StdRwLock<HashMap<(String, String), (TransferProgressEvent, Instant)>>>;

pub struct AppState {
    pub local_info: Arc<RwLock<LocalDeviceInfo>>,
    pub peers: Arc<RwLock<HashMap<String, PeerEntry>>>,
    pub transfer_manager: Arc<TransferManager>,
    pub mobile_portal: Arc<MobilePortalManager>,
    pub text_chat: Arc<TextChatStore>,
    pub sink: Arc<dyn TransferEventSink>,
    pub identity: crypto::DeviceIdentity,
    pub restricted_data_dir: PathBuf,
    pub allowed_send_paths: Arc<StdRwLock<AllowedPathsStore>>,
    pub active_transfers: ActiveTransferMap,
    pub discovery_status: Arc<StdRwLock<Option<DiscoveryStatusEvent>>>,
    pub discovery_handle: StdMutex<Option<DiscoveryHandle>>,
    pub startup_warning: StdRwLock<Option<String>>,
    pub state_seq: Arc<AtomicU64>,
    pub shutdown_tx: watch::Sender<bool>,
    pub shutdown_started: AtomicBool,
    pub allow_force_close: Arc<AtomicBool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalInfoResponse {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub port: u16,
    pub pubkey_hex: String,
    pub receive_dir: String,
    pub auto_accept: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TextToastEvent {
    pub device_id: String,
    pub sender_name: String,
    pub device_kind: String,
    pub preview: String,
    pub sent_at_unix: u64,
}

fn emit_text_toast(
    app: &tauri::AppHandle,
    text_chat: &TextChatStore,
    device_id: &str,
    sender_name: &str,
    device_kind: &str,
    raw_text: &str,
    sent_at_unix: u64,
) {
    let text_win_focused = text_chat.is_window_visible()
        && app
            .get_webview_window("text-window")
            .and_then(|w| w.is_focused().ok())
            .unwrap_or(false);
    if text_win_focused {
        return;
    }

    const TOAST_PREVIEW_MAX_CHARS: usize = 80;
    let normalized: String = raw_text.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = normalized.chars();
    let head: String = chars.by_ref().take(TOAST_PREVIEW_MAX_CHARS).collect();
    let preview = if chars.next().is_some() {
        let trimmed: String = head
            .chars()
            .take(TOAST_PREVIEW_MAX_CHARS.saturating_sub(1))
            .collect();
        format!("{trimmed}…")
    } else {
        head
    };

    let payload = TextToastEvent {
        device_id: device_id.to_string(),
        sender_name: sender_name.to_string(),
        device_kind: device_kind.to_string(),
        preview,
        sent_at_unix,
    };
    if let Err(e) = app.emit_to("main", "text-message-toast", payload) {
        eprintln!("[ipc] Failed to emit text-message-toast: {e}");
    }
}

struct TauriEventSink {
    app: tauri::AppHandle,
    active_transfers: ActiveTransferMap,
    state_seq: Arc<AtomicU64>,
    text_chat: Arc<TextChatStore>,
}

impl TransferEventSink for TauriEventSink {
    fn on_incoming_request(&self, event: IncomingTransferRequestEvent) {
        self.state_seq.fetch_add(1, Ordering::Relaxed);
        if let Err(e) = self.app.emit("incoming-transfer-request", event) {
            eprintln!("[ipc] Failed to emit incoming-transfer-request: {e}");
        }
    }

    fn on_incoming_closed(&self, session_id: &str) {
        self.state_seq.fetch_add(1, Ordering::Relaxed);
        if let Err(e) = self.app.emit("incoming-transfer-closed", session_id) {
            eprintln!("[ipc] Failed to emit incoming-transfer-closed: {e}");
        }
    }

    fn on_warning(&self, message: &str) {
        if let Err(e) = self.app.emit("transfer-warning", message) {
            eprintln!("[ipc] Failed to emit transfer-warning: {e}");
        }
    }

    fn on_progress(&self, event: TransferProgressEvent) {
        self.state_seq.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut guard) = self.active_transfers.write() {
            let key = (event.session_id.clone(), event.direction.clone());
            if matches!(
                event.status,
                TransferStatus::Completed | TransferStatus::Cancelled | TransferStatus::Error
            ) {
                guard.remove(&key);
            } else {
                if guard.len() >= MAX_ACTIVE_TRANSFER_SNAPSHOTS && !guard.contains_key(&key) {
                    guard.retain(|_, (v, _)| {
                        !matches!(
                            v.status,
                            TransferStatus::Completed
                                | TransferStatus::Cancelled
                                | TransferStatus::Error
                        )
                    });
                    if guard.len() >= MAX_ACTIVE_TRANSFER_SNAPSHOTS {
                        if let Some(oldest_key) = guard
                            .iter()
                            .min_by_key(|(_, (_, ts))| *ts)
                            .map(|(k, _)| k.clone())
                        {
                            guard.remove(&oldest_key);
                        }
                    }
                }
                guard.insert(key, (event.clone(), Instant::now()));
            }
        }
        if let Err(e) = self.app.emit("transfer-progress", event) {
            eprintln!("[ipc] Failed to emit transfer-progress: {e}");
        }
    }

    fn on_completed(&self, event: TransferCompletedEvent) {
        self.state_seq.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut guard) = self.active_transfers.write() {
            guard.remove(&(event.session_id.clone(), event.direction.clone()));
        }
        if let Err(e) = self.app.emit("transfer-completed", event) {
            eprintln!("[ipc] Failed to emit transfer-completed: {e}");
        }
    }

    fn on_error(&self, event: TransferErrorEvent) {
        self.state_seq.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut guard) = self.active_transfers.write() {
            guard.remove(&(event.session_id.clone(), event.direction.clone()));
        }
        if let Err(e) = self.app.emit("transfer-error", event) {
            eprintln!("[ipc] Failed to emit transfer-error: {e}");
        }
    }

    fn on_text_received(&self, event: IncomingTextEvent) {
        let (snapshot, _, _) = self.text_chat.append_incoming(
            &event.sender_id,
            &event.sender_name,
            TextDeviceKind::Pc,
            &event.sender_ip,
            &event.message_id,
            event.text.clone(),
            event.sent_at_unix,
        );
        if let Err(e) = self.app.emit("text-chat-updated", snapshot) {
            eprintln!("[ipc] Failed to emit text-chat-updated: {e}");
        }
        emit_text_toast(
            &self.app,
            &self.text_chat,
            &event.sender_id,
            &event.sender_name,
            "pc",
            &event.text,
            event.sent_at_unix,
        );
    }

    fn is_text_peer_blocked(&self, peer_id: &str) -> bool {
        self.text_chat.is_blocked(peer_id)
    }

    fn check_and_record_text_rate(&self, peer_id: &str) -> bool {
        self.text_chat.check_and_record_rate_limit(peer_id)
    }
}

fn is_unc_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    if raw.starts_with("//") {
        return true;
    }
    for comp in path.components() {
        if let Component::Prefix(prefix) = comp {
            return matches!(
                prefix.kind(),
                Prefix::UNC(_, _)
                    | Prefix::VerbatimUNC(_, _)
                    | Prefix::DeviceNS(_)
                    | Prefix::Verbatim(_)
            );
        }
    }
    #[cfg(not(windows))]
    if raw.starts_with(r"\\") && !raw.starts_with(r"\\?\") {
        return true;
    }
    false
}

fn strip_verbatim_disk_prefix(path: &Path) -> PathBuf {
    let is_verbatim_disk = matches!(
        path.components().next(),
        Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::VerbatimDisk(_))
    );
    if !is_verbatim_disk {
        return path.to_path_buf();
    }
    if let Some(s) = path.to_str() {
        if let Some(stripped) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(stripped);
        }
    }
    #[cfg(windows)]
    {
        use std::ffi::OsString;
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        const PREFIX: [u16; 4] = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
        let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.starts_with(&PREFIX) {
            return PathBuf::from(OsString::from_wide(&wide[PREFIX.len()..]));
        }
    }
    path.to_path_buf()
}

fn normalize_for_dir_prefix_cmp(path: &Path) -> String {
    let stripped = strip_verbatim_disk_prefix(path);
    let s = stripped.to_string_lossy().replace('/', "\\");
    let trimmed = s.trim_end_matches('\\');
    #[cfg(windows)]
    {
        trimmed.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        trimmed.to_string()
    }
}

fn path_matches_dir_or_child(normalized_path: &str, dir_prefix: &str) -> bool {
    if dir_prefix.is_empty() {
        return false;
    }
    normalized_path == dir_prefix || normalized_path.starts_with(&format!("{dir_prefix}\\"))
}

fn is_restricted_system_dir(path: &Path, restricted_data_dir: Option<&Path>) -> bool {
    let normalized = normalize_for_dir_prefix_cmp(path);

    if let Some(data_dir) = restricted_data_dir {
        let data_norm = normalize_for_dir_prefix_cmp(data_dir);
        if path_matches_dir_or_child(&normalized, &data_norm) {
            return true;
        }
    }

    #[cfg(windows)]
    {
        let restricted_vars = ["SystemRoot", "WINDIR", "ProgramFiles", "ProgramFiles(x86)"];
        for var in restricted_vars {
            if let Ok(val) = std::env::var(var) {
                let sys = val.trim_end_matches(['\\', '/']).to_ascii_lowercase();
                if path_matches_dir_or_child(&normalized, &sys) {
                    return true;
                }
            }
        }
        if let Ok(pd) = std::env::var("ProgramData") {
            let pd_clean = pd.trim_end_matches(['\\', '/']).to_ascii_lowercase();
            if !pd_clean.is_empty() {
                let start_menu = format!("{pd_clean}\\microsoft\\windows\\start menu");
                if path_matches_dir_or_child(&normalized, &start_menu) {
                    return true;
                }
            }
        }
        if let Ok(appdata) = std::env::var("APPDATA") {
            let appdata_clean = appdata.trim_end_matches(['\\', '/']).to_ascii_lowercase();
            if !appdata_clean.is_empty() {
                let startup =
                    format!("{appdata_clean}\\microsoft\\windows\\start menu\\programs\\startup");
                if path_matches_dir_or_child(&normalized, &startup) {
                    return true;
                }
            }
        }
    }
    #[cfg(not(windows))]
    let _ = normalized;
    false
}

fn normalize_allowlisted_path(raw: &Path, restricted_data_dir: Option<&Path>) -> Option<PathBuf> {
    if !raw.is_absolute()
        || is_unc_path(raw)
        || is_restricted_system_dir(raw, restricted_data_dir)
    {
        return None;
    }
    if raw.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    if is_windows_reparse_or_symlink_path(raw) {
        return None;
    }
    let canonical = std::fs::canonicalize(raw).ok()?;
    let normalized = strip_verbatim_disk_prefix(&canonical);
    if is_unc_path(&normalized) || is_restricted_system_dir(&normalized, restricted_data_dir) {
        return None;
    }
    Some(normalized)
}

fn register_allowed_paths(
    store: &Arc<StdRwLock<AllowedPathsStore>>,
    paths: &[PathBuf],
    restricted_data_dir: Option<&Path>,
) {
    let normalized: Vec<PathBuf> = paths
        .iter()
        .filter_map(|p| normalize_allowlisted_path(p, restricted_data_dir))
        .collect();
    if normalized.is_empty() {
        return;
    }
    let Ok(mut guard) = store.write() else {
        return;
    };
    for norm in normalized {
        guard.insert(norm);
    }
}

fn is_path_allowlisted(
    raw: &str,
    store: &Arc<StdRwLock<AllowedPathsStore>>,
    restricted_data_dir: Option<&Path>,
) -> Result<String, String> {
    let candidate = Path::new(raw.trim());
    if !candidate.is_absolute() {
        return Err("Only absolute local paths are allowed".to_string());
    }
    if is_unc_path(candidate) {
        return Err("UNC network paths are not permitted".to_string());
    }
    if candidate
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err("Parent directory traversal is not permitted".to_string());
    }
    if is_restricted_system_dir(candidate, restricted_data_dir) {
        return Err("Restricted system paths cannot be shared".to_string());
    }
    if is_windows_reparse_or_symlink_path(candidate) {
        return Err("Symlinks, junctions, and inaccessible paths cannot be shared".to_string());
    }

    let canonical = std::fs::canonicalize(candidate)
        .map_err(|e| format!("Cannot resolve path '{}': {e}", candidate.display()))?;
    let normalized = strip_verbatim_disk_prefix(&canonical);
    if is_unc_path(&normalized) || is_restricted_system_dir(&normalized, restricted_data_dir) {
        return Err("Resolved path points outside allowed local folders".to_string());
    }

    let allowed = {
        let guard = store
            .read()
            .map_err(|_| "Allowlist lock unavailable".to_string())?;
        normalized.ancestors().any(|anc| guard.contains(anc))
    };

    if !allowed {
        return Err("Selected path was not authorized via file picker or drag-and-drop".to_string());
    }

    normalized
        .to_str()
        .map(ToString::to_string)
        .ok_or_else(|| "Selected path is not valid UTF-8".to_string())
}

async fn ensure_valid_receive_dir(
    raw_path: &str,
    restricted_data_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err("Receive directory path cannot be empty".to_string());
    }

    let raw = PathBuf::from(trimmed);
    let restricted = restricted_data_dir.map(Path::to_path_buf);
    tokio::task::spawn_blocking(move || {
        if !raw.is_absolute() {
            return Err("Receive directory must be an absolute path".to_string());
        }
        if is_unc_path(&raw) {
            return Err("UNC network paths cannot be used as receive directory".to_string());
        }
        if raw.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err("Receive directory cannot contain '..'".to_string());
        }
        let normalized = strip_verbatim_disk_prefix(&raw.components().collect::<PathBuf>());
        if normalized.as_os_str().is_empty()
            || is_restricted_system_dir(&normalized, restricted.as_deref())
        {
            return Err("Selected folder is a protected system directory".to_string());
        }

        let normalized_long = to_long_path(&normalized);
        std::fs::create_dir_all(&normalized_long).map_err(|e| {
            format!(
                "Failed to create directory '{}': {e}",
                normalized.display()
            )
        })?;

        let meta = std::fs::symlink_metadata(&normalized_long).map_err(|e| {
            format!(
                "Failed to inspect directory '{}': {e}",
                normalized.display()
            )
        })?;

        if !meta.is_dir() || is_windows_reparse_or_symlink_path(&normalized) {
            return Err(format!(
                "Selected path '{}' is not a valid local directory",
                normalized.display()
            ));
        }

        if let Ok(canon) = std::fs::canonicalize(&normalized_long) {
            let canon_clean = strip_verbatim_disk_prefix(&canon);
            if is_restricted_system_dir(&canon_clean, restricted.as_deref()) {
                return Err("Selected folder resolves inside a protected directory".to_string());
            }
        }

        // Write probe verifies real NTFS permissions / read-only media (`AUD-040`).
        let probe = normalized.join(format!(".ft_write_probe_{}", uuid::Uuid::new_v4()));
        let probe_long = to_long_path(&probe);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe_long)
        {
            Ok(f) => {
                drop(f);
                let _ = std::fs::remove_file(&probe_long);
            }
            Err(e) => {
                return Err(format!(
                    "Receive directory '{}' is not writable: {e}",
                    normalized.display()
                ));
            }
        }

        Ok(normalized)
    })
    .await
    .map_err(|e| format!("Directory validation task failed: {e}"))?
}

#[tauri::command]
async fn get_local_info(state: tauri::State<'_, AppState>) -> Result<LocalInfoResponse, String> {
    let local = state.local_info.read().await.clone();
    let receive_dir = state
        .transfer_manager
        .get_receive_dir()
        .await
        .to_string_lossy()
        .into_owned();
    let auto_accept = state.transfer_manager.get_auto_accept().await;

    if let Some(warning) = state
        .startup_warning
        .write()
        .ok()
        .and_then(|mut g| g.take())
    {
        state.sink.on_warning(&warning);
    }

    Ok(LocalInfoResponse {
        id: local.id,
        name: local.name,
        ip: local.ip,
        port: local.port,
        pubkey_hex: local.pubkey_hex,
        receive_dir,
        auto_accept,
    })
}

#[tauri::command]
async fn get_peers(state: tauri::State<'_, AppState>) -> Result<SnapshotResponse<PeerInfo>, String> {
    let seq = state.state_seq.load(Ordering::Relaxed);
    let items = discovery::get_sorted_peers(&state.peers).await;
    Ok(SnapshotResponse { seq, items })
}

#[tauri::command]
async fn get_pending_requests(
    state: tauri::State<'_, AppState>,
) -> Result<SnapshotResponse<IncomingTransferRequestEvent>, String> {
    let seq = state.state_seq.load(Ordering::Relaxed);
    let items = state.transfer_manager.get_pending_requests().await;
    Ok(SnapshotResponse { seq, items })
}

#[tauri::command]
async fn get_active_transfers(
    state: tauri::State<'_, AppState>,
) -> Result<SnapshotResponse<TransferProgressEvent>, String> {
    let seq = state.state_seq.load(Ordering::Relaxed);
    let items = state
        .active_transfers
        .read()
        .map(|g| g.values().map(|(evt, _)| evt.clone()).collect())
        .unwrap_or_default();
    Ok(SnapshotResponse { seq, items })
}

#[tauri::command]
async fn get_discovery_status(
    state: tauri::State<'_, AppState>,
) -> Result<Option<DiscoveryStatusEvent>, String> {
    Ok(state
        .discovery_status
        .read()
        .ok()
        .and_then(|g| g.clone()))
}

#[tauri::command]
async fn set_auto_accept(
    state: tauri::State<'_, AppState>,
    enabled: bool,
) -> Result<bool, String> {
    state.transfer_manager.set_auto_accept(enabled).await;
    Ok(state.transfer_manager.get_auto_accept().await)
}

async fn validate_allowlisted_paths(
    state: &AppState,
    paths: Vec<String>,
) -> Result<Vec<String>, String> {
    let allowlist = Arc::clone(&state.allowed_send_paths);
    let restricted_dir = state.restricted_data_dir.clone();
    tokio::task::spawn_blocking(move || {
        let mut out = Vec::with_capacity(paths.len());
        for raw in &paths {
            out.push(is_path_allowlisted(raw, &allowlist, Some(&restricted_dir))?);
        }
        Ok::<Vec<String>, String>(out)
    })
    .await
    .map_err(|e| format!("Path validation task failed: {e}"))?
}

#[tauri::command]
async fn start_send(
    state: tauri::State<'_, AppState>,
    peer_id: String,
    paths: Vec<String>,
) -> Result<String, String> {
    if paths.is_empty() {
        return Err("No files or folders selected".to_string());
    }

    let validated_paths = validate_allowlisted_paths(&state, paths).await?;

    let peer_entry = {
        let peers = state.peers.read().await;
        peers
            .get(&peer_id)
            .cloned()
            .ok_or_else(|| format!("Peer '{peer_id}' is not online"))?
    };

    let expected_pubkey = crypto::hex_to_bytes::<32>(&peer_entry.info.pubkey_hex)
        .map_err(|e| format!("Peer '{peer_id}' has invalid or missing public key: {e}"))?;
    if crypto::device_id_from_pubkey(&expected_pubkey) != peer_id {
        return Err(format!(
            "Peer '{peer_id}' identity mismatch: public key does not match peer ID"
        ));
    }

    let local = state.local_info.read().await.clone();

    state
        .transfer_manager
        .start_send(
            local.id,
            local.name,
            local.ip,
            local.port,
            peer_id,
            peer_entry.info.ip,
            peer_entry.info.port,
            expected_pubkey,
            peer_entry.info.name,
            validated_paths,
            Arc::clone(&state.peers),
            Arc::clone(&state.sink),
        )
        .await
}

#[tauri::command]
async fn accept_transfer(
    state: tauri::State<'_, AppState>,
    session_id: String,
) -> Result<(), String> {
    state.transfer_manager.accept_transfer(&session_id).await
}

#[tauri::command]
async fn reject_transfer(
    state: tauri::State<'_, AppState>,
    session_id: String,
) -> Result<(), String> {
    state.transfer_manager.reject_transfer(&session_id).await
}

#[tauri::command]
async fn pause_transfer(
    state: tauri::State<'_, AppState>,
    session_id: String,
    direction: Option<String>,
) -> Result<(), String> {
    state
        .transfer_manager
        .pause_transfer_directed(&session_id, direction.as_deref())
        .await
}

#[tauri::command]
async fn resume_transfer(
    state: tauri::State<'_, AppState>,
    session_id: String,
    direction: Option<String>,
) -> Result<(), String> {
    state
        .transfer_manager
        .resume_transfer_directed(&session_id, direction.as_deref())
        .await
}

#[tauri::command]
async fn cancel_transfer(
    state: tauri::State<'_, AppState>,
    session_id: String,
    direction: Option<String>,
) -> Result<(), String> {
    if session_id.starts_with("mob-") {
        return state.mobile_portal.cancel_transfer(&session_id).await;
    }
    state
        .transfer_manager
        .cancel_transfer_directed(&session_id, direction.as_deref())
        .await
}

#[tauri::command]
async fn start_mobile_portal(
    state: tauri::State<'_, AppState>,
    preferred_ip: Option<String>,
) -> Result<MobilePortalStatusSnapshot, String> {
    state.mobile_portal.start(preferred_ip).await
}

#[tauri::command]
async fn stop_mobile_portal(
    state: tauri::State<'_, AppState>,
) -> Result<MobilePortalStatusSnapshot, String> {
    Ok(state.mobile_portal.stop().await)
}

#[tauri::command]
async fn get_mobile_portal_status(
    state: tauri::State<'_, AppState>,
) -> Result<MobilePortalStatusSnapshot, String> {
    Ok(state.mobile_portal.status().await)
}

#[tauri::command]
async fn set_mobile_selected_ip(
    state: tauri::State<'_, AppState>,
    ip: String,
) -> Result<MobilePortalStatusSnapshot, String> {
    state.mobile_portal.set_selected_ip(ip).await
}

#[tauri::command]
async fn set_mobile_shared_paths(
    state: tauri::State<'_, AppState>,
    paths: Vec<String>,
) -> Result<MobilePortalStatusSnapshot, String> {
    let validated = if paths.is_empty() {
        Vec::new()
    } else {
        validate_allowlisted_paths(&state, paths).await?
    };
    state.mobile_portal.set_shared_paths(validated).await
}

#[tauri::command]
async fn set_mobile_auto_accept(
    state: tauri::State<'_, AppState>,
    enabled: bool,
) -> Result<MobilePortalStatusSnapshot, String> {
    Ok(state.mobile_portal.set_auto_accept_uploads(enabled).await)
}

#[tauri::command]
async fn respond_mobile_client(
    state: tauri::State<'_, AppState>,
    client_id: String,
    approve: bool,
) -> Result<MobilePortalStatusSnapshot, String> {
    state.mobile_portal.respond_client(&client_id, approve).await
}

#[tauri::command]
async fn revoke_mobile_client(
    state: tauri::State<'_, AppState>,
    client_id: String,
) -> Result<MobilePortalStatusSnapshot, String> {
    state.mobile_portal.revoke_client(&client_id).await
}

#[tauri::command]
async fn respond_mobile_upload_batch(
    state: tauri::State<'_, AppState>,
    batch_id: String,
    approve: bool,
) -> Result<MobilePortalStatusSnapshot, String> {
    state
        .mobile_portal
        .respond_upload_batch(&batch_id, approve)
        .await
}

#[tauri::command]
async fn open_text_window(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
    target_device_id: Option<String>,
) -> Result<TextChatSnapshot, String> {
    state.text_chat.set_window_visible(true);

    let snapshot = if target_device_id.is_some() {
        state.text_chat.select_device(target_device_id)
    } else {
        let current = state.text_chat.snapshot();
        if let Some(sel) = current.selected_device_id {
            state.text_chat.mark_thread_read(&sel)
        } else {
            current
        }
    };

    let _ = app.emit("text-chat-updated", &snapshot);

    if let Some(win) = app.get_webview_window("text-window") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    } else {
        tauri::WebviewWindowBuilder::new(
            &app,
            "text-window",
            tauri::WebviewUrl::App("text.html".into()),
        )
        .title("FastTransfer — Kirim Teks")
        .inner_size(760.0, 540.0)
        .min_inner_size(600.0, 440.0)
        .disable_drag_drop_handler()
        .build()
        .map_err(|e| format!("Gagal membuka jendela teks: {e}"))?;
    }

    Ok(snapshot)
}

#[tauri::command]
async fn get_text_chat_snapshot(
    state: tauri::State<'_, AppState>,
) -> Result<TextChatSnapshot, String> {
    Ok(state.text_chat.snapshot())
}

#[tauri::command]
async fn select_text_thread(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
    device_id: Option<String>,
) -> Result<TextChatSnapshot, String> {
    let snapshot = state.text_chat.select_device(device_id);
    let _ = app.emit("text-chat-updated", &snapshot);
    Ok(snapshot)
}

#[tauri::command]
async fn set_text_peer_blocked(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
    device_id: String,
    blocked: bool,
) -> Result<TextChatSnapshot, String> {
    let snapshot = state.text_chat.set_blocked(&device_id, blocked);
    let _ = app.emit("text-chat-updated", &snapshot);
    Ok(snapshot)
}

#[tauri::command]
async fn clear_text_thread(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
    device_id: String,
) -> Result<TextChatSnapshot, String> {
    let snapshot = state.text_chat.clear_thread(&device_id);
    let _ = app.emit("text-chat-updated", &snapshot);
    Ok(snapshot)
}

#[tauri::command]
async fn send_text_message(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
    device_id: String,
    device_kind: TextDeviceKind,
    text: String,
) -> Result<TextChatSnapshot, String> {
    let cleaned = protocol::sanitize_text_message(&text)?;
    let message_id = uuid::Uuid::new_v4().to_string();
    let sent_at_unix = now_unix_secs();

    let snapshot = match device_kind {
        TextDeviceKind::Pc => {
            let (peer_pubkey, target_addr, peer_name, peer_ip, has_text_cap) = {
                let peers = state.peers.read().await;
                let entry = peers
                    .get(&device_id)
                    .ok_or_else(|| "Perangkat tidak ditemukan atau sedang offline".to_string())?;
                let pubkey = crypto::hex_to_bytes::<32>(&entry.info.pubkey_hex)
                    .map_err(|e| format!("Kunci publik perangkat tujuan tidak valid: {e}"))?;
                if crypto::device_id_from_pubkey(&pubkey) != device_id {
                    return Err("Identitas perangkat tujuan tidak cocok".to_string());
                }
                let ip: IpAddr = entry
                    .info
                    .ip
                    .parse()
                    .map_err(|_| "Alamat IP perangkat tujuan tidak valid".to_string())?;
                let addr = SocketAddr::new(ip, entry.info.port);
                let has_cap = entry.capabilities.iter().any(|c| c == "text-v1")
                    || entry.info.capabilities.iter().any(|c| c == "text-v1");
                (
                    pubkey,
                    addr,
                    entry.info.name.clone(),
                    entry.info.ip.clone(),
                    has_cap,
                )
            };

            if !has_text_cap {
                return Err(
                    "Perangkat tujuan masih versi lama dan belum mendukung Kirim Teks."
                        .to_string(),
                );
            }

            let local_name = { state.local_info.read().await.name.clone() };
            state
                .transfer_manager
                .send_text_message(
                    peer_pubkey,
                    target_addr.ip(),
                    target_addr.port(),
                    local_name,
                    message_id.clone(),
                    cleaned.clone(),
                    sent_at_unix,
                )
                .await?;

            state.text_chat.append_outgoing(
                &device_id,
                &peer_name,
                TextDeviceKind::Pc,
                &peer_ip,
                &message_id,
                cleaned,
                sent_at_unix,
            )
        }
        TextDeviceKind::Mobile => {
            state
                .mobile_portal
                .send_text_to_client(&device_id, message_id.clone(), cleaned.clone(), sent_at_unix)
                .await?;

            let status = state.mobile_portal.status().await;
            let (device_label, peer_ip) = status
                .clients
                .into_iter()
                .find(|c| c.client_id == device_id)
                .map(|c| (c.device_label, c.peer_ip))
                .unwrap_or_else(|| ("Browser HP".to_string(), String::new()));

            state.text_chat.append_outgoing(
                &device_id,
                &device_label,
                TextDeviceKind::Mobile,
                &peer_ip,
                &message_id,
                cleaned,
                sent_at_unix,
            )
        }
    };

    let _ = app.emit("text-chat-updated", &snapshot);
    Ok(snapshot)
}

async fn run_graceful_shutdown(state: &AppState) {
    if state
        .shutdown_started
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }

    let _ = state.shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_millis(2200), async {
        tokio::join!(
            state.transfer_manager.cancel_all_for_shutdown(),
            state.mobile_portal.shutdown(),
        );
    })
    .await;

    let discovery_handle = state
        .discovery_handle
        .lock()
        .ok()
        .and_then(|mut g| g.take());
    if let Some(handle) = discovery_handle {
        let _ = tokio::time::timeout(Duration::from_secs(1), handle.shutdown()).await;
    }

    state.identity.cleanup_ephemeral_dir();
}

#[tauri::command]
async fn confirm_exit(app: tauri::AppHandle, state: tauri::State<'_, AppState>) -> Result<(), String> {
    state.allow_force_close.store(true, Ordering::SeqCst);
    state.text_chat.set_window_visible(false);
    for (label, w) in app.webview_windows() {
        if label != "main" {
            let _ = w.destroy();
        }
    }
    run_graceful_shutdown(&state).await;
    app.exit(0);
    Ok(())
}

#[tauri::command]
async fn pick_files(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<String>, String> {
    let picked = tokio::task::spawn_blocking(move || app.dialog().file().blocking_pick_files())
        .await
        .map_err(|e| format!("Failed to open file picker dialog: {e}"))?;

    let mut path_bufs = Vec::new();
    let mut strings = Vec::new();
    for fp in picked.unwrap_or_default() {
        if let Ok(pb) = fp.into_path() {
            if let Some(s) = pb.to_str() {
                strings.push(s.to_string());
                path_bufs.push(pb);
            }
        }
    }

    let allowlist = Arc::clone(&state.allowed_send_paths);
    let restricted_dir = state.restricted_data_dir.clone();
    tokio::task::spawn_blocking(move || {
        register_allowed_paths(&allowlist, &path_bufs, Some(&restricted_dir));
    })
    .await
    .map_err(|e| format!("Failed to register selected files: {e}"))?;

    Ok(strings)
}

#[tauri::command]
async fn pick_folder(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<Option<String>, String> {
    let picked = tokio::task::spawn_blocking(move || app.dialog().file().blocking_pick_folder())
        .await
        .map_err(|e| format!("Failed to open folder picker dialog: {e}"))?;

    let Some(fp) = picked else {
        return Ok(None);
    };
    let pb = fp
        .into_path()
        .map_err(|e| format!("Invalid folder path selected: {e}"))?;
    let path_str = pb
        .to_str()
        .map(ToString::to_string)
        .ok_or_else(|| "Selected folder path is not valid UTF-8".to_string())?;

    let allowlist = Arc::clone(&state.allowed_send_paths);
    let restricted_dir = state.restricted_data_dir.clone();
    tokio::task::spawn_blocking(move || {
        register_allowed_paths(&allowlist, &[pb], Some(&restricted_dir));
    })
    .await
    .map_err(|e| format!("Failed to register selected folder: {e}"))?;

    Ok(Some(path_str))
}

#[tauri::command]
async fn pick_receive_dir(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<Option<String>, String> {
    let picked = tokio::task::spawn_blocking(move || app.dialog().file().blocking_pick_folder())
        .await
        .map_err(|e| format!("Failed to open folder picker dialog: {e}"))?;

    let Some(file_path) = picked else {
        return Ok(None);
    };
    let raw = file_path
        .into_path()
        .map_err(|e| format!("Invalid folder path selected: {e}"))?;
    let raw_str = raw
        .to_str()
        .map(ToString::to_string)
        .ok_or_else(|| "Selected folder path is not valid UTF-8".to_string())?;

    let normalized =
        ensure_valid_receive_dir(&raw_str, Some(state.restricted_data_dir.as_path())).await?;
    state
        .transfer_manager
        .set_receive_dir(normalized.clone())
        .await;
    Ok(normalized.to_str().map(ToString::to_string))
}

fn select_default_receive_dir(
    app: &tauri::App,
    restricted_data_dir: &Path,
) -> (PathBuf, Option<String>) {
    let mut candidates = Vec::new();
    if let Ok(dl) = app.path().download_dir() {
        candidates.push(dl);
    }
    if let Some(up) = std::env::var_os("USERPROFILE") {
        candidates.push(PathBuf::from(up).join("Downloads"));
    }
    if let Ok(local_app_data) = app.path().local_data_dir() {
        candidates.push(local_app_data.join("FastTransfer").join("Received"));
    } else if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") {
        candidates.push(
            PathBuf::from(local_app_data)
                .join("FastTransfer")
                .join("Received"),
        );
    }
    candidates.push(std::env::temp_dir().join("FastTransfer"));

    for cand in &candidates {
        if let Some(s) = cand.to_str() {
            if let Ok(valid) = tauri::async_runtime::block_on(ensure_valid_receive_dir(
                s,
                Some(restricted_data_dir),
            )) {
                return (valid, None);
            }
        }
    }

    let fallback = candidates
        .pop()
        .unwrap_or_else(|| PathBuf::from("FastTransfer"));
    let warning = format!(
        "Tidak ada folder default penerima yang dapat ditulis; menggunakan '{}'. Silakan pilih folder penerima secara manual di pengaturan.",
        fallback.display()
    );
    eprintln!("[setup] Warning: {warning}");
    (fallback, Some(warning))
}

pub fn run() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let identity = match crypto::DeviceIdentity::load_or_create() {
                Ok(id) => id,
                Err(e) => {
                    eprintln!("[setup] Failed to initialize device identity: {e}");
                    return Err(e.into());
                }
            };
            let restricted_data_dir = strip_verbatim_disk_prefix(
                &std::fs::canonicalize(&identity.data_dir)
                    .unwrap_or_else(|_| identity.data_dir.clone()),
            );

            let session_store = match session_store::SessionStore::new(
                &identity.data_dir,
                identity.store_key,
            ) {
                Ok(store) => Arc::new(store),
                Err(e) => {
                    eprintln!("[setup] Failed to initialize session store: {e}");
                    return Err(e.into());
                }
            };

            let (default_receive_dir, startup_warning) =
                select_default_receive_dir(app, &restricted_data_dir);
            let local_id = identity.device_id.clone();
            let local_pubkey_hex = identity.pubkey_hex.clone();
            let local_name = discovery::detect_hostname();
            let local_ip = discovery::detect_local_ip();

            let transfer_manager = match TransferManager::new(
                default_receive_dir,
                false,
                identity.clone(),
                session_store,
            ) {
                Ok(mgr) => Arc::new(mgr),
                Err(e) => {
                    eprintln!("[setup] Failed to initialize TransferManager: {e}");
                    return Err(e.into());
                }
            };

            let active_transfers = Arc::new(StdRwLock::new(HashMap::new()));
            let state_seq = Arc::new(AtomicU64::new(1));
            let text_chat = Arc::new(TextChatStore::new());
            let sink: Arc<dyn TransferEventSink> = Arc::new(TauriEventSink {
                app: app.handle().clone(),
                active_transfers: Arc::clone(&active_transfers),
                state_seq: Arc::clone(&state_seq),
                text_chat: Arc::clone(&text_chat),
            });

            if let Some(ref warning) = startup_warning {
                sink.on_warning(warning);
            }

            let app_handle_mobile = app.handle().clone();
            let mobile_portal = Arc::new(MobilePortalManager::new(
                local_name.clone(),
                Arc::clone(&transfer_manager),
                Arc::clone(&sink),
                Arc::new(move |snapshot| {
                    let _ = app_handle_mobile.emit("mobile-portal-updated", snapshot);
                }),
            ));

            let app_handle_text = app.handle().clone();
            let text_chat_mobile = Arc::clone(&text_chat);
            mobile_portal.set_text_handler(Arc::new(move |msg| {
                if text_chat_mobile.is_blocked(&msg.client_id) {
                    return;
                }
                let (snapshot, _, _) = text_chat_mobile.append_incoming(
                    &msg.client_id,
                    &msg.device_label,
                    TextDeviceKind::Mobile,
                    &msg.peer_ip,
                    &msg.message_id,
                    msg.text.clone(),
                    msg.sent_at_unix,
                );
                let _ = app_handle_text.emit("text-chat-updated", snapshot);
                emit_text_toast(
                    &app_handle_text,
                    &text_chat_mobile,
                    &msg.client_id,
                    &msg.device_label,
                    "mobile",
                    &msg.text,
                    msg.sent_at_unix,
                );
            }));

            let (shutdown_tx, shutdown_rx) = watch::channel(false);

            let port = match tauri::async_runtime::block_on(
                transfer_manager.start_listener(Arc::clone(&sink), shutdown_rx.clone()),
            ) {
                Ok(bound_port) => bound_port,
                Err(e) => {
                    eprintln!("[setup] Failed to start TCP receive listener: {e}");
                    return Err(e.into());
                }
            };

            let local_info_snapshot = LocalDeviceInfo {
                id: local_id,
                name: local_name,
                ip: local_ip,
                port,
                pubkey_hex: local_pubkey_hex,
            };

            let local_info = Arc::new(RwLock::new(local_info_snapshot));
            let peers: Arc<RwLock<HashMap<String, PeerEntry>>> =
                Arc::new(RwLock::new(HashMap::new()));
            let allowed_send_paths = Arc::new(StdRwLock::new(AllowedPathsStore::new()));
            let discovery_status = Arc::new(StdRwLock::new(None));
            let allow_force_close = Arc::new(AtomicBool::new(false));

            let app_peers = app.handle().clone();
            let seq_peers = Arc::clone(&state_seq);
            let app_local = app.handle().clone();
            let app_status = app.handle().clone();
            let status_store = Arc::clone(&discovery_status);

            let discovery_handle = match discovery::start_discovery(
                identity.clone(),
                Arc::clone(&local_info),
                Arc::clone(&peers),
                shutdown_rx,
                Arc::new(move |peer_list| {
                    seq_peers.fetch_add(1, Ordering::Relaxed);
                    let _ = app_peers.emit("peers-updated", peer_list);
                }),
                Arc::new(move |updated_local| {
                    let _ = app_local.emit("local-info-updated", updated_local);
                }),
                Arc::new(move |status| {
                    if let Ok(mut g) = status_store.write() {
                        *g = Some(status.clone());
                    }
                    let _ = app_status.emit("discovery-status-updated", status);
                }),
            ) {
                Ok(handle) => Some(handle),
                Err(e) => {
                    eprintln!("[setup] Discovery service failed to start: {e}");
                    let err_status = DiscoveryStatusEvent {
                        mdns_active: false,
                        udp_listening: false,
                        udp_degraded: true,
                        message: Some(format!("Discovery gagal dijalankan: {e}")),
                    };
                    if let Ok(mut g) = discovery_status.write() {
                        *g = Some(err_status.clone());
                    }
                    let _ = app.emit("discovery-status-updated", err_status);
                    None
                }
            };

            let state = AppState {
                local_info,
                peers,
                transfer_manager,
                mobile_portal,
                text_chat,
                sink,
                identity,
                restricted_data_dir,
                allowed_send_paths,
                active_transfers,
                discovery_status,
                discovery_handle: StdMutex::new(discovery_handle),
                startup_warning: StdRwLock::new(startup_warning),
                state_seq,
                shutdown_tx,
                shutdown_started: AtomicBool::new(false),
                allow_force_close,
            };
            app.manage(state);

            Ok(())
        })
        .on_window_event(|window, event| match event {
            WindowEvent::DragDrop(tauri::DragDropEvent::Drop { paths, .. }) => {
                if window.label() != "main" {
                    return;
                }
                if let Some(state) = window.try_state::<AppState>() {
                    let allowlist = Arc::clone(&state.allowed_send_paths);
                    let restricted_dir = state.restricted_data_dir.clone();
                    let dropped_paths = paths.clone();
                    let win = window.clone();
                    tauri::async_runtime::spawn_blocking(move || {
                        register_allowed_paths(&allowlist, &dropped_paths, Some(&restricted_dir));
                        let mut items = Vec::with_capacity(dropped_paths.len());
                        for p in &dropped_paths {
                            if let Some(s) = p.to_str() {
                                let long = to_long_path(p);
                                let is_dir = std::fs::symlink_metadata(&long)
                                    .map(|m| m.is_dir())
                                    .unwrap_or(false);
                                items.push(DroppedItemInfo {
                                    path: s.to_string(),
                                    is_dir,
                                });
                            }
                        }
                        if !items.is_empty() {
                            let _ = win.emit("native-files-dropped", items);
                        }
                    });
                }
            }
            WindowEvent::Focused(true) => {
                if window.label() == "text-window" {
                    if let Some(state) = window.try_state::<AppState>() {
                        if state.text_chat.is_window_visible() {
                            if let Some(sel) = state.text_chat.snapshot().selected_device_id {
                                let snap = state.text_chat.mark_thread_read(&sel);
                                let _ = window.app_handle().emit("text-chat-updated", snap);
                            }
                        }
                    }
                }
            }
            WindowEvent::CloseRequested { api, .. } => {
                if let Some(state) = window.try_state::<AppState>() {
                    if window.label() == "text-window" {
                        if !state.allow_force_close.load(Ordering::SeqCst)
                            && !state.shutdown_started.load(Ordering::SeqCst)
                        {
                            api.prevent_close();
                            state.text_chat.set_window_visible(false);
                            let _ = window.hide();
                        }
                        return;
                    }
                    if window.label() == "main" {
                        if state.allow_force_close.load(Ordering::SeqCst) {
                            state.text_chat.set_window_visible(false);
                            for (label, w) in window.app_handle().webview_windows() {
                                if label != "main" {
                                    let _ = w.destroy();
                                }
                            }
                            return;
                        }
                        let has_active = state
                            .active_transfers
                            .read()
                            .map(|g| !g.is_empty())
                            .unwrap_or(false)
                            || state.transfer_manager.try_has_pending_offers();
                        if has_active {
                            api.prevent_close();
                            let _ = window.emit("close-requested-with-active", ());
                        } else {
                            state.text_chat.set_window_visible(false);
                            for (label, w) in window.app_handle().webview_windows() {
                                if label != "main" {
                                    let _ = w.destroy();
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            get_local_info,
            get_peers,
            get_pending_requests,
            get_active_transfers,
            get_discovery_status,
            set_auto_accept,
            start_send,
            accept_transfer,
            reject_transfer,
            pause_transfer,
            resume_transfer,
            cancel_transfer,
            confirm_exit,
            pick_files,
            pick_folder,
            pick_receive_dir,
            start_mobile_portal,
            stop_mobile_portal,
            get_mobile_portal_status,
            set_mobile_selected_ip,
            set_mobile_shared_paths,
            set_mobile_auto_accept,
            respond_mobile_client,
            revoke_mobile_client,
            respond_mobile_upload_batch,
            open_text_window,
            get_text_chat_snapshot,
            select_text_thread,
            set_text_peer_blocked,
            clear_text_thread,
            send_text_message,
        ])
        .build(tauri::generate_context!())
        .expect("error while building FastTransfer");

    app.run(|app_handle, event| {
        if matches!(event, RunEvent::ExitRequested { .. } | RunEvent::Exit) {
            if let Some(state) = app_handle.try_state::<AppState>() {
                tauri::async_runtime::block_on(run_graceful_shutdown(&state));
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_unc_path_and_verbatim_disk() {
        assert!(!is_unc_path(Path::new(r"\\?\C:\foo")));
        assert!(!is_unc_path(Path::new(r"C:\foo")));
        assert!(is_unc_path(Path::new(r"\\?\UNC\srv\share")));
        assert!(is_unc_path(Path::new(r"\\srv\share")));
        assert!(is_unc_path(Path::new("//srv/share")));
        assert!(is_unc_path(Path::new(r"\\.\pipe\fasttransfer")));
    }

    #[test]
    fn test_strip_verbatim_disk_prefix() {
        assert_eq!(
            strip_verbatim_disk_prefix(Path::new(r"\\?\C:\Users\Test\file.txt")),
            PathBuf::from(r"C:\Users\Test\file.txt")
        );
        assert_eq!(
            strip_verbatim_disk_prefix(Path::new(r"C:\Users\Test\file.txt")),
            PathBuf::from(r"C:\Users\Test\file.txt")
        );
        assert_eq!(
            strip_verbatim_disk_prefix(Path::new(r"\\?\UNC\srv\share\file.txt")),
            PathBuf::from(r"\\?\UNC\srv\share\file.txt")
        );
    }

    #[test]
    fn test_is_restricted_system_dir_protects_data_dir_and_startup() {
        let data_dir = PathBuf::from(r"C:\Users\Tester\AppData\Local\com.fasttransfer.app");
        assert!(is_restricted_system_dir(&data_dir, Some(&data_dir)));
        assert!(is_restricted_system_dir(
            &data_dir.join("identity.key"),
            Some(&data_dir)
        ));
        assert!(is_restricted_system_dir(
            Path::new(r"\\?\C:\Users\Tester\AppData\Local\com.fasttransfer.app\sessions\1.json"),
            Some(&data_dir)
        ));
        assert!(!is_restricted_system_dir(
            Path::new(r"C:\Users\Tester\AppData\Local\FastTransfer\Received"),
            Some(&data_dir)
        ));

        #[cfg(windows)]
        if let Ok(appdata) = std::env::var("APPDATA") {
            let startup = PathBuf::from(appdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup");
            assert!(is_restricted_system_dir(&startup, Some(&data_dir)));
            assert!(is_restricted_system_dir(
                &startup.join("payload.lnk"),
                Some(&data_dir)
            ));
        }
    }

    #[test]
    fn test_allowed_paths_store_fifo_eviction_and_ancestors_lookup() {
        let mut store = AllowedPathsStore::new();
        for i in 0..(MAX_ALLOWED_PATHS + 5) {
            store.insert(PathBuf::from(format!(r"C:\Allowed\Item_{i}")));
        }
        assert_eq!(store.len(), MAX_ALLOWED_PATHS);
        for i in 0..5 {
            assert!(!store.contains(Path::new(&format!(r"C:\Allowed\Item_{i}"))));
        }
        for i in 5..(MAX_ALLOWED_PATHS + 5) {
            assert!(store.contains(Path::new(&format!(r"C:\Allowed\Item_{i}"))));
        }

        let allowed_root = PathBuf::from(r"C:\Allowed\Item_100");
        let nested = allowed_root.join("sub").join("deep.bin");
        assert!(nested.ancestors().any(|anc| store.contains(anc)));

        let sibling = PathBuf::from(r"C:\Allowed\Item_100_sibling\deep.bin");
        assert!(!sibling.ancestors().any(|anc| store.contains(anc)));
    }

    #[test]
    fn test_allowlist_uniform_disk_and_verbatim_disk_paths() {
        let temp_base = std::env::temp_dir().join(format!("ft_lib_test_{}", uuid::Uuid::new_v4()));
        let sub_dir = temp_base.join("folder");
        let file_path = sub_dir.join("sample.txt");
        std::fs::create_dir_all(&sub_dir).expect("create temp dir");
        std::fs::write(&file_path, b"hello").expect("write sample file");

        let store = Arc::new(StdRwLock::new(AllowedPathsStore::new()));
        let verbatim_dir = PathBuf::from(format!(r"\\?\{}", sub_dir.display()));
        register_allowed_paths(&store, &[verbatim_dir], None);

        let disk_file_str = file_path.to_string_lossy().into_owned();
        let res_disk = is_path_allowlisted(&disk_file_str, &store, None);
        assert!(res_disk.is_ok(), "disk path should be allowlisted: {res_disk:?}");

        let verbatim_file_str = format!(r"\\?\{}", file_path.display());
        let res_verbatim = is_path_allowlisted(&verbatim_file_str, &store, None);
        assert!(
            res_verbatim.is_ok(),
            "verbatim disk path should also be allowlisted: {res_verbatim:?}"
        );
        assert_eq!(res_disk.unwrap(), res_verbatim.unwrap());

        let _ = std::fs::remove_dir_all(&temp_base);
    }
}
