//! FastTransfer v2 backend — Tauri v2 state, IPC commands, and event bridge.
//!
//! Created by TcalaNU (https://github.com/TcalaNU)

pub mod crypto;
pub mod discovery;
pub mod protocol;
pub mod session_store;
pub mod transfer;

use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::{Emitter, Manager, RunEvent, WindowEvent};
use tauri_plugin_dialog::DialogExt;
use tokio::sync::{watch, RwLock};

use crate::discovery::{DiscoveryStatusEvent, LocalDeviceInfo, PeerEntry, PeerInfo};
use crate::transfer::{
    IncomingTransferRequestEvent, TransferCompletedEvent, TransferErrorEvent, TransferEventSink,
    TransferManager, TransferProgressEvent, TransferStatus,
};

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

pub struct AppState {
    pub local_info: Arc<RwLock<LocalDeviceInfo>>,
    pub peers: Arc<RwLock<HashMap<String, PeerEntry>>>,
    pub transfer_manager: Arc<TransferManager>,
    pub sink: Arc<dyn TransferEventSink>,
    pub allowed_send_paths: Arc<StdRwLock<HashSet<PathBuf>>>,
    pub active_transfers: Arc<StdRwLock<HashMap<(String, String), TransferProgressEvent>>>,
    pub discovery_status: Arc<StdRwLock<Option<DiscoveryStatusEvent>>>,
    pub state_seq: Arc<AtomicU64>,
    pub shutdown_tx: watch::Sender<bool>,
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

struct TauriEventSink {
    app: tauri::AppHandle,
    active_transfers: Arc<StdRwLock<HashMap<(String, String), TransferProgressEvent>>>,
    state_seq: Arc<AtomicU64>,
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
                if guard.len() >= 128 && !guard.contains_key(&key) {
                    guard.retain(|_, v| {
                        !matches!(
                            v.status,
                            TransferStatus::Completed
                                | TransferStatus::Cancelled
                                | TransferStatus::Error
                        )
                    });
                }
                guard.insert(key, event.clone());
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
}

fn is_unc_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    raw.starts_with(r"\\") || raw.starts_with("//")
}

fn is_restricted_system_dir(path: &Path) -> bool {
    #[cfg(windows)]
    {
        let normalized = path
            .to_string_lossy()
            .replace('/', "\\")
            .trim_start_matches(r"\\?\")
            .to_ascii_lowercase();
        let restricted_vars = ["SystemRoot", "WINDIR", "ProgramFiles", "ProgramFiles(x86)"];
        for var in restricted_vars {
            if let Ok(val) = std::env::var(var) {
                let sys = val.to_ascii_lowercase();
                if !sys.is_empty()
                    && (normalized == sys || normalized.starts_with(&format!("{sys}\\")))
                {
                    return true;
                }
            }
        }
        if let Ok(pd) = std::env::var("ProgramData") {
            let startup = format!("{}\\microsoft\\windows\\start menu", pd.to_ascii_lowercase());
            if normalized.starts_with(&startup) {
                return true;
            }
        }
    }
    #[cfg(not(windows))]
    let _ = path;
    false
}

fn normalize_allowlisted_path(raw: &Path) -> Option<PathBuf> {
    if !raw.is_absolute() || is_unc_path(raw) || is_restricted_system_dir(raw) {
        return None;
    }
    if raw.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    std::fs::canonicalize(raw)
        .ok()
        .or_else(|| Some(raw.components().collect()))
}

fn register_allowed_paths(store: &Arc<StdRwLock<HashSet<PathBuf>>>, paths: &[PathBuf]) {
    let Ok(mut guard) = store.write() else {
        return;
    };
    if guard.len() > 20_000 {
        guard.clear();
    }
    for p in paths {
        if let Some(norm) = normalize_allowlisted_path(p) {
            guard.insert(norm);
        }
    }
}

fn is_path_allowlisted(raw: &str, store: &Arc<StdRwLock<HashSet<PathBuf>>>) -> Result<String, String> {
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
    if is_restricted_system_dir(candidate) {
        return Err("Restricted system paths cannot be shared".to_string());
    }

    let canonical = std::fs::canonicalize(candidate)
        .map_err(|e| format!("Cannot resolve path '{}': {e}", candidate.display()))?;
    if is_unc_path(&canonical) || is_restricted_system_dir(&canonical) {
        return Err("Resolved path points outside allowed local folders".to_string());
    }

    let allowed = {
        let guard = store
            .read()
            .map_err(|_| "Allowlist lock unavailable".to_string())?;
        guard.iter().any(|root| canonical == *root || canonical.starts_with(root))
    };

    if !allowed {
        return Err("Selected path was not authorized via file picker or drag-and-drop".to_string());
    }

    canonical
        .to_str()
        .map(ToString::to_string)
        .ok_or_else(|| "Selected path is not valid UTF-8".to_string())
}

async fn ensure_valid_receive_dir(raw_path: &str) -> Result<PathBuf, String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err("Receive directory path cannot be empty".to_string());
    }

    let raw = PathBuf::from(trimmed);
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
        let normalized: PathBuf = raw.components().collect();
        if normalized.as_os_str().is_empty() || is_restricted_system_dir(&normalized) {
            return Err("Selected folder is a protected system directory".to_string());
        }

        std::fs::create_dir_all(&normalized).map_err(|e| {
            format!(
                "Failed to create directory '{}': {e}",
                normalized.display()
            )
        })?;

        let meta = std::fs::symlink_metadata(&normalized).map_err(|e| {
            format!(
                "Failed to inspect directory '{}': {e}",
                normalized.display()
            )
        })?;

        if !meta.is_dir() || meta.file_type().is_symlink() {
            return Err(format!(
                "Selected path '{}' is not a valid local directory",
                normalized.display()
            ));
        }

        // Write probe verifies real NTFS permissions / read-only media (`AUD-040`).
        let probe = normalized.join(format!(".ft_write_probe_{}", uuid::Uuid::new_v4()));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe)
        {
            Ok(f) => {
                drop(f);
                let _ = std::fs::remove_file(&probe);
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
        .map(|g| g.values().cloned().collect())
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

#[tauri::command]
async fn start_send(
    state: tauri::State<'_, AppState>,
    peer_id: String,
    paths: Vec<String>,
) -> Result<String, String> {
    if paths.is_empty() {
        return Err("No files or folders selected".to_string());
    }

    let mut validated_paths = Vec::with_capacity(paths.len());
    for raw in &paths {
        validated_paths.push(is_path_allowlisted(raw, &state.allowed_send_paths)?);
    }

    let peer_entry = {
        let peers = state.peers.read().await;
        peers
            .get(&peer_id)
            .cloned()
            .ok_or_else(|| format!("Peer '{peer_id}' is not online"))?
    };

    if peer_entry.info.legacy_v2 {
        return Err("Perangkat tujuan masih menggunakan FastTransfer v0.2 — harap update ke v0.3.".to_string());
    }

    let expected_pubkey = crypto::hex_to_bytes::<32>(&peer_entry.info.pubkey_hex).ok();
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
    state
        .transfer_manager
        .cancel_transfer_directed(&session_id, direction.as_deref())
        .await
}

#[tauri::command]
async fn confirm_exit(app: tauri::AppHandle, state: tauri::State<'_, AppState>) -> Result<(), String> {
    state.allow_force_close.store(true, Ordering::SeqCst);
    let _ = state.shutdown_tx.send(true);
    let mgr = Arc::clone(&state.transfer_manager);
    let _ = tokio::time::timeout(Duration::from_secs(2), mgr.cancel_all_for_shutdown()).await;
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
    register_allowed_paths(&state.allowed_send_paths, &path_bufs);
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
    register_allowed_paths(&state.allowed_send_paths, &[pb]);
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

    let normalized = ensure_valid_receive_dir(&raw_str).await?;
    state
        .transfer_manager
        .set_receive_dir(normalized.clone())
        .await;
    Ok(normalized.to_str().map(ToString::to_string))
}

fn select_default_receive_dir(app: &tauri::App, identity_data_dir: &Path) -> PathBuf {
    let mut candidates = Vec::new();
    if let Ok(dl) = app.path().download_dir() {
        candidates.push(dl);
    }
    if let Some(up) = std::env::var_os("USERPROFILE") {
        candidates.push(PathBuf::from(up).join("Downloads"));
    }
    candidates.push(identity_data_dir.join("Received"));
    candidates.push(std::env::temp_dir().join("FastTransfer"));

    for cand in &candidates {
        if let Some(s) = cand.to_str() {
            if tauri::async_runtime::block_on(ensure_valid_receive_dir(s)).is_ok() {
                return cand.clone();
            }
        }
    }
    candidates.pop().unwrap_or_else(|| PathBuf::from("FastTransfer"))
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

            let default_receive_dir = select_default_receive_dir(app, &identity.data_dir);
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
            let sink: Arc<dyn TransferEventSink> = Arc::new(TauriEventSink {
                app: app.handle().clone(),
                active_transfers: Arc::clone(&active_transfers),
                state_seq: Arc::clone(&state_seq),
            });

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
            let allowed_send_paths = Arc::new(StdRwLock::new(HashSet::new()));
            let discovery_status = Arc::new(StdRwLock::new(None));
            let allow_force_close = Arc::new(AtomicBool::new(false));

            let state = AppState {
                local_info: Arc::clone(&local_info),
                peers: Arc::clone(&peers),
                transfer_manager: Arc::clone(&transfer_manager),
                sink: Arc::clone(&sink),
                allowed_send_paths,
                active_transfers,
                discovery_status: Arc::clone(&discovery_status),
                state_seq: Arc::clone(&state_seq),
                shutdown_tx,
                allow_force_close,
            };
            app.manage(state);

            let app_peers = app.handle().clone();
            let seq_peers = Arc::clone(&state_seq);
            let app_local = app.handle().clone();
            let app_status = app.handle().clone();
            let status_store = Arc::clone(&discovery_status);

            if let Err(e) = discovery::start_discovery(
                identity,
                local_info,
                peers,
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
                eprintln!("[setup] Discovery service failed to start: {e}");
            }

            Ok(())
        })
        .on_window_event(|window, event| match event {
            WindowEvent::DragDrop(tauri::DragDropEvent::Drop { paths, .. }) => {
                if let Some(state) = window.try_state::<AppState>() {
                    register_allowed_paths(&state.allowed_send_paths, paths);
                    let mut items = Vec::with_capacity(paths.len());
                    for p in paths {
                        if let Some(s) = p.to_str() {
                            let is_dir = std::fs::symlink_metadata(p)
                                .map(|m| m.is_dir())
                                .unwrap_or(false);
                            items.push(DroppedItemInfo {
                                path: s.to_string(),
                                is_dir,
                            });
                        }
                    }
                    if !items.is_empty() {
                        let _ = window.emit("native-files-dropped", items);
                    }
                }
            }
            WindowEvent::CloseRequested { api, .. } => {
                if let Some(state) = window.try_state::<AppState>() {
                    if state.allow_force_close.load(Ordering::SeqCst) {
                        return;
                    }
                    let has_active = state
                        .active_transfers
                        .read()
                        .map(|g| !g.is_empty())
                        .unwrap_or(false);
                    if has_active {
                        api.prevent_close();
                        let _ = window.emit("close-requested-with-active", ());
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
        ])
        .build(tauri::generate_context!())
        .expect("error while building FastTransfer");

    app.run(|app_handle, event| {
        if matches!(event, RunEvent::ExitRequested { .. } | RunEvent::Exit) {
            if let Some(state) = app_handle.try_state::<AppState>() {
                let _ = state.shutdown_tx.send(true);
                let mgr = Arc::clone(&state.transfer_manager);
                let _ = tauri::async_runtime::block_on(tokio::time::timeout(
                    Duration::from_millis(1500),
                    mgr.cancel_all_for_shutdown(),
                ));
            }
        }
    });
}
