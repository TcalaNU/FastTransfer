//! FastTransfer v2 backend — Tauri v2 state, IPC commands, and event bridge.
//!
//! Created by TcalaNU (https://github.com/TcalaNU)

pub mod discovery;
pub mod protocol;
pub mod transfer;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tauri::{Emitter, Manager};
use tauri_plugin_dialog::DialogExt;
use tokio::sync::RwLock;

use crate::discovery::{LocalDeviceInfo, PeerInfo};
use crate::transfer::{
    IncomingTransferRequestEvent, TransferCompletedEvent, TransferErrorEvent, TransferEventSink,
    TransferManager, TransferProgressEvent,
};

pub struct AppState {
    pub local_info: Arc<RwLock<LocalDeviceInfo>>,
    pub peers: Arc<RwLock<HashMap<String, PeerInfo>>>,
    pub transfer_manager: Arc<TransferManager>,
    pub sink: Arc<dyn TransferEventSink>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalInfoResponse {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub port: u16,
    pub receive_dir: String,
    pub auto_accept: bool,
}

struct TauriEventSink {
    app: tauri::AppHandle,
}

impl TransferEventSink for TauriEventSink {
    fn on_incoming_request(&self, event: IncomingTransferRequestEvent) {
        let _ = self.app.emit("incoming-transfer-request", event);
    }

    fn on_progress(&self, event: TransferProgressEvent) {
        let _ = self.app.emit("transfer-progress", event);
    }

    fn on_completed(&self, event: TransferCompletedEvent) {
        let _ = self.app.emit("transfer-completed", event);
    }

    fn on_error(&self, event: TransferErrorEvent) {
        let _ = self.app.emit("transfer-error", event);
    }
}

async fn ensure_valid_receive_dir(raw_path: &str) -> Result<PathBuf, String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err("Receive directory path cannot be empty".to_string());
    }

    let normalized: PathBuf = Path::new(trimmed).components().collect();
    if normalized.as_os_str().is_empty() {
        return Err("Invalid receive directory path".to_string());
    }

    tokio::fs::create_dir_all(&normalized)
        .await
        .map_err(|e| format!("Failed to create directory '{}': {e}", normalized.display()))?;

    let meta = tokio::fs::metadata(&normalized)
        .await
        .map_err(|e| format!("Failed to inspect directory '{}': {e}", normalized.display()))?;

    if !meta.is_dir() {
        return Err(format!(
            "Selected path '{}' is not a directory",
            normalized.display()
        ));
    }

    Ok(normalized)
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
        receive_dir,
        auto_accept,
    })
}

#[tauri::command]
async fn get_peers(state: tauri::State<'_, AppState>) -> Result<Vec<PeerInfo>, String> {
    Ok(discovery::get_sorted_peers(&state.peers).await)
}

#[tauri::command]
async fn set_receive_dir(
    state: tauri::State<'_, AppState>,
    path: String,
) -> Result<String, String> {
    let normalized = ensure_valid_receive_dir(&path).await?;
    state
        .transfer_manager
        .set_receive_dir(normalized.clone())
        .await;
    Ok(normalized.to_string_lossy().into_owned())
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

    let peer = {
        let peers = state.peers.read().await;
        peers
            .get(&peer_id)
            .cloned()
            .ok_or_else(|| format!("Peer '{peer_id}' is not online"))?
    };

    let local = state.local_info.read().await.clone();

    state
        .transfer_manager
        .start_send(
            local.id,
            local.name,
            local.ip,
            peer.ip,
            peer.port,
            peer.name,
            paths,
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
) -> Result<(), String> {
    state.transfer_manager.pause_transfer(&session_id).await
}

#[tauri::command]
async fn resume_transfer(
    state: tauri::State<'_, AppState>,
    session_id: String,
) -> Result<(), String> {
    state.transfer_manager.resume_transfer(&session_id).await
}

#[tauri::command]
async fn cancel_transfer(
    state: tauri::State<'_, AppState>,
    session_id: String,
) -> Result<(), String> {
    state.transfer_manager.cancel_transfer(&session_id).await
}

#[tauri::command]
async fn pick_files(app: tauri::AppHandle) -> Result<Vec<String>, String> {
    let picked = tokio::task::spawn_blocking(move || app.dialog().file().blocking_pick_files())
        .await
        .map_err(|e| format!("Failed to open file picker dialog: {e}"))?;

    Ok(picked
        .unwrap_or_default()
        .into_iter()
        .map(|p| p.to_string())
        .collect())
}

#[tauri::command]
async fn pick_folder(app: tauri::AppHandle) -> Result<Option<String>, String> {
    let picked = tokio::task::spawn_blocking(move || app.dialog().file().blocking_pick_folder())
        .await
        .map_err(|e| format!("Failed to open folder picker dialog: {e}"))?;

    Ok(picked.map(|p| p.to_string()))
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

    let normalized = ensure_valid_receive_dir(&file_path.to_string()).await?;
    state
        .transfer_manager
        .set_receive_dir(normalized.clone())
        .await;
    Ok(Some(normalized.to_string_lossy().into_owned()))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let default_receive_dir = app
                .path()
                .download_dir()
                .ok()
                .or_else(|| {
                    std::env::var_os("USERPROFILE").map(|p| PathBuf::from(p).join("Downloads"))
                })
                .unwrap_or_else(|| std::env::temp_dir().join("FastTransfer"));

            if let Err(e) = std::fs::create_dir_all(&default_receive_dir) {
                eprintln!(
                    "[setup] Warning: failed to create default receive directory '{}': {e}",
                    default_receive_dir.display()
                );
            }

            let local_id = uuid::Uuid::new_v4().to_string();
            let local_name = discovery::detect_hostname();
            let local_ip = discovery::detect_local_ip();

            let transfer_manager = Arc::new(TransferManager::new(default_receive_dir, false));
            let sink: Arc<dyn TransferEventSink> = Arc::new(TauriEventSink {
                app: app.handle().clone(),
            });

            let port = match tauri::async_runtime::block_on(
                transfer_manager.start_listener(Arc::clone(&sink)),
            ) {
                Ok(bound_port) => bound_port,
                Err(e) => {
                    eprintln!("[setup] Failed to start TCP receive listener: {e}");
                    return Err(std::io::Error::new(std::io::ErrorKind::Other, e).into());
                }
            };

            let local_info_snapshot = LocalDeviceInfo {
                id: local_id,
                name: local_name,
                ip: local_ip,
                port,
            };

            let peers: Arc<RwLock<HashMap<String, PeerInfo>>> =
                Arc::new(RwLock::new(HashMap::new()));

            let state = AppState {
                local_info: Arc::new(RwLock::new(local_info_snapshot.clone())),
                peers: Arc::clone(&peers),
                transfer_manager: Arc::clone(&transfer_manager),
                sink: Arc::clone(&sink),
            };
            app.manage(state);

            let app_handle = app.handle().clone();
            if let Err(e) = discovery::start_discovery(
                local_info_snapshot,
                Arc::clone(&peers),
                Arc::new(move |peer_list| {
                    let _ = app_handle.emit("peers-updated", peer_list);
                }),
            ) {
                eprintln!("[setup] Discovery service failed to start: {e}");
            }

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_local_info,
            get_peers,
            set_receive_dir,
            set_auto_accept,
            start_send,
            accept_transfer,
            reject_transfer,
            pause_transfer,
            resume_transfer,
            cancel_transfer,
            pick_files,
            pick_folder,
            pick_receive_dir,
        ])
        .run(tauri::generate_context!())
        .expect("error while running FastTransfer");
}
