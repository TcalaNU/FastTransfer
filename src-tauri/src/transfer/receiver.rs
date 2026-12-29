//! Receiver session validation, staging isolation, atomic non-overwrite finalization, and O(1) resume.
//!
//! FastTransfer v3 — by TcalaNU (https://github.com/TcalaNU)

use std::collections::{HashMap, HashSet};
use std::io::SeekFrom;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::fs::File;
use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch, Mutex, OwnedMutexGuard, OwnedSemaphorePermit};
use tokio_rustls::TlsStream;
use uuid::Uuid;

use crate::crypto::{
    constant_time_eq, extract_ed25519_pubkey_from_cert, hex_to_bytes, random_token_hex,
};
use crate::protocol::{
    clamp_chunk_size, is_bidi_or_control_char, read_frame_bounded, sanitize_display_name,
    sanitize_relative_path, sanitize_text_message, ChunkBufferPool, FileManifestEntry, Frame,
    OfferPayload, ProtocolError, TextAckPayload, TextMessagePayload, BLOCK_SIZE, MAX_CHUNK_SIZE,
    MAX_CONTROL_FRAME_PAYLOAD, PROTOCOL_VERSION, STAGING_DIR_NAME,
};

use super::fs_ops::{
    ensure_staging_dir, finalize_file_non_overwrite_with_retry, hash_single_block_sync,
    open_part_file_existing, open_part_file_new, remove_file_with_retry, staging_part_path,
    to_long_path, verify_no_symlink_under, BlockDigestAccumulator,
};
use super::{
    now_unix_secs, spawn_frame_reader_pooled, write_frame_timeout, ControlState, IncomingTextEvent,
    IncomingTransferRequestEvent, PendingOfferSlot, ProgressTracker, ReceiveSessionMeta,
    RecentlyCompletedSession, TlsWriteHalf, TransferCompletedEvent, TransferDirection,
    TransferErrorEvent, TransferEventSink, TransferManager, TransferStatus, HANDSHAKE_TIMEOUT,
    HEARTBEAT_INTERVAL, IDLE_READ_TIMEOUT, LARGE_SYNC_THRESHOLD_BYTES, MAX_OFFER_FILES,
    MAX_PENDING_OFFERS, MAX_PENDING_PER_IP, MAX_RECEIVE_SESSIONS, METADATA_SAVE_MIN_FILE_BYTES,
    PENDING_OFFER_TIMEOUT, PREEMPT_MIN_INTERVAL,
};

const SESSION_SAVE_COALESCE_INTERVAL: Duration = Duration::from_secs(5);
const SESSION_SAVE_COALESCE_FILES: usize = 50;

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
        file: File,
        acc: Box<BlockDigestAccumulator>,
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

    fn part_path_cloned(&self) -> Option<PathBuf> {
        match self {
            ActiveReceiveFile::Writing { part_path, .. } => Some(part_path.clone()),
            _ => None,
        }
    }

    async fn flush_and_drop(self) -> Option<(u32, Vec<[u8; 32]>, u64)> {
        if let ActiveReceiveFile::Writing {
            entry,
            mut file,
            acc,
            offset,
            ..
        } = self
        {
            let _ = file.flush().await;
            drop(file);
            Some((entry.index, acc.completed_blocks_snapshot(), offset))
        } else {
            None
        }
    }

    async fn drop_and_delete_part(self) {
        if let ActiveReceiveFile::Writing {
            file, part_path, ..
        } = self
        {
            drop(file);
            remove_file_with_retry(&part_path).await;
        }
    }
}

struct ReceiverSessionCtx {
    manager: Arc<TransferManager>,
    meta_arc: Arc<Mutex<ReceiveSessionMeta>>,
    session_id: String,
    sender_name: String,
    save_dir: PathBuf,
    files_map: Arc<HashMap<u32, FileManifestEntry>>,
    total_files: u32,
    total_bytes: u64,
    sink: Arc<dyn TransferEventSink>,
    chunk_pool: ChunkBufferPool,
}

fn sanitized_path_key_lower(sanitized: &Path) -> String {
    sanitized
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().to_lowercase()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn plain_staging_part_path(save_dir: &Path, part_path: &Path) -> PathBuf {
    save_dir
        .join(STAGING_DIR_NAME)
        .join(part_path.file_name().unwrap_or_default())
}

async fn resolve_file_info(
    active: &ActiveReceiveFile,
    meta_arc: &Arc<Mutex<ReceiveSessionMeta>>,
) -> (String, u32, u64) {
    match active {
        ActiveReceiveFile::None => {
            let meta = meta_arc.lock().await;
            (meta.last_file_name.clone(), meta.last_file_index, 0)
        }
        _ => active.current_file_info_owned(),
    }
}

async fn persist_session_snapshot(
    manager: &TransferManager,
    meta_arc: &Arc<Mutex<ReceiveSessionMeta>>,
    sink: &Arc<dyn TransferEventSink>,
    session_id: &str,
) -> bool {
    let stored_snap = {
        let meta = meta_arc.lock().await;
        meta.should_persist().then(|| meta.to_stored_session())
    };
    let Some(snapshot) = stored_snap else {
        return false;
    };
    match manager.session_store.save_async(snapshot).await {
        Ok(()) => true,
        Err(e) => {
            eprintln!("[transfer] Failed to persist session {session_id}: {e}");
            sink.on_warning(&format!("Failed to save resume metadata: {e}"));
            false
        }
    }
}

async fn reject_tls_stream(
    stream: &mut TlsStream<TcpStream>,
    session_id: String,
    reason: impl Into<String>,
    retryable: bool,
) {
    let _ = write_frame_timeout(
        stream,
        &Frame::Reject {
            session_id,
            reason: reason.into(),
            retryable,
        },
    )
    .await;
    let _ = stream.shutdown().await;
}

#[allow(clippy::too_many_arguments)]
async fn fail_receiver_session(
    ctx: &ReceiverSessionCtx,
    write_half: &mut TlsWriteHalf,
    reader_handle: &tokio::task::JoinHandle<()>,
    active: &mut ActiveReceiveFile,
    progress: &mut ProgressTracker,
    fname: &str,
    file_index: u32,
    completed_bytes: u64,
    msg: String,
) {
    let _ = write_frame_timeout(
        write_half,
        &Frame::VerifyErr {
            file_index,
            message: msg.clone(),
        },
    )
    .await;
    let _ = write_half.shutdown().await;
    std::mem::replace(active, ActiveReceiveFile::None)
        .drop_and_delete_part()
        .await;
    reader_handle.abort();
    progress.emit_forced(
        &ctx.sink,
        fname,
        file_index,
        completed_bytes,
        TransferStatus::Error,
    );
    ctx.sink.on_error(TransferErrorEvent {
        session_id: ctx.session_id.clone(),
        direction: "receive".to_string(),
        message: msg,
        is_rejection: false,
    });
    ctx.manager.cleanup_receive_session(&ctx.session_id).await;
}

#[allow(clippy::too_many_arguments)]
async fn cancel_receiver_session(
    ctx: &ReceiverSessionCtx,
    write_half: &mut TlsWriteHalf,
    reader_handle: &tokio::task::JoinHandle<()>,
    active: ActiveReceiveFile,
    progress: &mut ProgressTracker,
    completed_bytes: u64,
    send_cancel_frame: bool,
    reason: &str,
) {
    let (fname, fidx, foff) = resolve_file_info(&active, &ctx.meta_arc).await;
    if send_cancel_frame {
        let _ = write_frame_timeout(
            write_half,
            &Frame::Cancel {
                session_id: ctx.session_id.clone(),
                reason: reason.to_string(),
            },
        )
        .await;
    }
    let _ = write_half.shutdown().await;
    active.drop_and_delete_part().await;
    let leftover_part = {
        let mut meta = ctx.meta_arc.lock().await;
        meta.active_part_path.take()
    };
    if let Some(p) = leftover_part {
        remove_file_with_retry(&p).await;
    }
    ctx.manager.mark_session_cancelled(&ctx.session_id).await;
    reader_handle.abort();
    progress.emit_forced(
        &ctx.sink,
        &fname,
        fidx,
        completed_bytes.saturating_add(foff),
        TransferStatus::Cancelled,
    );
    ctx.manager.cleanup_receive_session(&ctx.session_id).await;
}

async fn disconnect_receiver_session(
    ctx: &ReceiverSessionCtx,
    write_half: &mut TlsWriteHalf,
    reader_handle: &tokio::task::JoinHandle<()>,
    ctrl_rx: &mut watch::Receiver<ControlState>,
    active: ActiveReceiveFile,
    progress: &mut ProgressTracker,
    completed_bytes: u64,
) {
    if *ctrl_rx.borrow_and_update() == ControlState::Cancelled
        || ctx.manager.is_session_cancelled(&ctx.session_id).await
    {
        cancel_receiver_session(
            ctx,
            write_half,
            reader_handle,
            active,
            progress,
            completed_bytes,
            false,
            "Cancelled by receiver",
        )
        .await;
        return;
    }

    let (fname, fidx, foff) = resolve_file_info(&active, &ctx.meta_arc).await;
    let flushed_part_path = active.part_path_cloned();
    if let Some((dfidx, blocks, _)) = active.flush_and_drop().await {
        let mut meta = ctx.meta_arc.lock().await;
        meta.file_block_hashes.insert(dfidx, blocks);
        meta.last_activity = Instant::now();
    } else {
        let mut meta = ctx.meta_arc.lock().await;
        meta.last_activity = Instant::now();
    }

    let _ = persist_session_snapshot(&ctx.manager, &ctx.meta_arc, &ctx.sink, &ctx.session_id).await;

    if *ctrl_rx.borrow_and_update() == ControlState::Cancelled
        || ctx.manager.is_session_cancelled(&ctx.session_id).await
    {
        if let Some(p) = flushed_part_path {
            remove_file_with_retry(&p).await;
        }
        let leftover_part = {
            let mut meta = ctx.meta_arc.lock().await;
            meta.active_part_path.take()
        };
        if let Some(p) = leftover_part {
            remove_file_with_retry(&p).await;
        }
        let _ = write_half.shutdown().await;
        ctx.manager.mark_session_cancelled(&ctx.session_id).await;
        reader_handle.abort();
        progress.emit_forced(
            &ctx.sink,
            &fname,
            fidx,
            completed_bytes.saturating_add(foff),
            TransferStatus::Cancelled,
        );
        ctx.manager.cleanup_receive_session(&ctx.session_id).await;
        return;
    }

    reader_handle.abort();
    progress.reset_speed_window();
    progress.emit_forced(
        &ctx.sink,
        &fname,
        fidx,
        completed_bytes.saturating_add(foff),
        TransferStatus::Reconnecting,
    );
}

pub(super) async fn handle_incoming_connection(
    manager: Arc<TransferManager>,
    stream: TcpStream,
    peer_addr: SocketAddr,
    ingress_permit: OwnedSemaphorePermit,
    sink: Arc<dyn TransferEventSink>,
) {
    let _task_guard = manager.acquire_active_task();
    let _ip_guard = match manager.try_acquire_ip_ingress(peer_addr.ip()) {
        Some(g) => g,
        None => return,
    };

    let tls = match tokio::time::timeout(HANDSHAKE_TIMEOUT, manager.tls_acceptor.accept(stream)).await
    {
        Ok(Ok(s)) => s,
        _ => return,
    };

    let peer_pubkey = match tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .ok_or_else(|| "Missing client certificate".to_string())
        .and_then(extract_ed25519_pubkey_from_cert)
    {
        Ok(pk) => pk,
        Err(_) => return,
    };

    let mut tls_stream = TlsStream::from(tls);
    let first_frame = match tokio::time::timeout(
        Duration::from_secs(30),
        read_frame_bounded(&mut tls_stream, MAX_CHUNK_SIZE, true),
    )
    .await
    {
        Ok(Ok(frame)) => frame,
        _ => return,
    };

    drop(ingress_permit);

    match first_frame {
        Frame::Offer(offer) => {
            let Ok(offer_permit) = Arc::clone(&manager.offer_semaphore).try_acquire_owned() else {
                reject_tls_stream(
                    &mut tls_stream,
                    offer.session_id,
                    "Receiver busy with maximum concurrent offers",
                    true,
                )
                .await;
                return;
            };
            handle_offer_connection(
                manager,
                tls_stream,
                peer_addr,
                peer_pubkey,
                offer,
                offer_permit,
                sink,
            )
            .await;
        }
        Frame::ResumeReq {
            session_id,
            file_index,
            resume_token,
        } => {
            let Ok(resume_permit) = Arc::clone(&manager.resume_semaphore).try_acquire_owned()
            else {
                reject_tls_stream(
                    &mut tls_stream,
                    session_id,
                    "Receiver busy with concurrent resume requests",
                    true,
                )
                .await;
                return;
            };
            handle_resume_connection(
                manager,
                tls_stream,
                peer_pubkey,
                session_id,
                file_index,
                resume_token,
                resume_permit,
                sink,
            )
            .await;
        }
        Frame::TextMessage(msg) => {
            handle_text_connection(manager, tls_stream, peer_addr, peer_pubkey, msg, sink).await;
        }
        _ => {}
    }
}

async fn send_text_ack_and_shutdown(
    stream: &mut TlsStream<TcpStream>,
    message_id: String,
    accepted: bool,
    reason: Option<String>,
) {
    let _ = write_frame_timeout(
        stream,
        &Frame::TextAck(TextAckPayload {
            message_id,
            accepted,
            reason,
        }),
    )
    .await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

async fn handle_text_connection(
    manager: Arc<TransferManager>,
    mut tls_stream: TlsStream<TcpStream>,
    peer_addr: SocketAddr,
    peer_pubkey: [u8; 32],
    msg: TextMessagePayload,
    sink: Arc<dyn TransferEventSink>,
) {
    let Ok(_text_permit) = Arc::clone(&manager.text_semaphore).try_acquire_owned() else {
        send_text_ack_and_shutdown(
            &mut tls_stream,
            msg.message_id,
            false,
            Some("rate_limited".to_string()),
        )
        .await;
        return;
    };

    let peer_id = crate::crypto::device_id_from_pubkey(&peer_pubkey);

    if sink.is_text_peer_blocked(&peer_id) {
        send_text_ack_and_shutdown(
            &mut tls_stream,
            msg.message_id,
            false,
            Some("blocked".to_string()),
        )
        .await;
        return;
    }

    if !sink.check_and_record_text_rate(&peer_id) {
        send_text_ack_and_shutdown(
            &mut tls_stream,
            msg.message_id,
            false,
            Some("rate_limited".to_string()),
        )
        .await;
        return;
    }

    let cleaned = match sanitize_text_message(&msg.text) {
        Ok(text) => text,
        Err(e) => {
            send_text_ack_and_shutdown(&mut tls_stream, msg.message_id, false, Some(e)).await;
            return;
        }
    };

    if msg.message_id.trim().is_empty()
        || msg.message_id.len() > 128
        || msg.message_id.chars().any(is_bidi_or_control_char)
    {
        send_text_ack_and_shutdown(
            &mut tls_stream,
            msg.message_id,
            false,
            Some("ID pesan tidak valid".to_string()),
        )
        .await;
        return;
    }

    sink.on_text_received(IncomingTextEvent {
        message_id: msg.message_id.clone(),
        sender_id: peer_id,
        sender_name: sanitize_display_name(&msg.sender_name, "Perangkat", 64),
        sender_ip: peer_addr.ip().to_string(),
        text: cleaned,
        sent_at_unix: msg.sent_at_unix,
    });

    send_text_ack_and_shutdown(&mut tls_stream, msg.message_id, true, None).await;
}

async fn handle_offer_connection(
    manager: Arc<TransferManager>,
    mut stream: TlsStream<TcpStream>,
    peer_addr: SocketAddr,
    peer_pubkey: [u8; 32],
    offer: OfferPayload,
    offer_permit: OwnedSemaphorePermit,
    sink: Arc<dyn TransferEventSink>,
) {
    if Uuid::parse_str(&offer.session_id).is_err() {
        reject_tls_stream(&mut stream, offer.session_id, "Invalid session ID format", false).await;
        return;
    }

    if manager.is_session_cancelled(&offer.session_id).await {
        reject_tls_stream(&mut stream, offer.session_id, "Session ID was cancelled", false).await;
        return;
    }

    if offer.protocol_version != PROTOCOL_VERSION {
        reject_tls_stream(
            &mut stream,
            offer.session_id,
            format!(
                "Unsupported protocol version {} (expected {})",
                offer.protocol_version, PROTOCOL_VERSION
            ),
            false,
        )
        .await;
        return;
    }

    let expected_sender_id = crate::crypto::device_id_from_pubkey(&peer_pubkey);
    if offer.sender_id != expected_sender_id {
        reject_tls_stream(
            &mut stream,
            offer.session_id,
            "Sender ID does not match authenticated TLS certificate",
            false,
        )
        .await;
        return;
    }

    if offer.files.is_empty() {
        reject_tls_stream(
            &mut stream,
            offer.session_id,
            "Transfer must contain at least 1 file",
            false,
        )
        .await;
        return;
    }

    if offer.files.len() > MAX_OFFER_FILES || offer.empty_dirs.len() > MAX_OFFER_FILES {
        reject_tls_stream(
            &mut stream,
            offer.session_id,
            "Offer file count out of allowed range",
            false,
        )
        .await;
        return;
    }

    let mut seen_indices: HashSet<u32> = HashSet::with_capacity(offer.files.len());
    let mut seen_rel_lower: HashSet<String> = HashSet::with_capacity(offer.files.len());
    let mut dir_prefixes_lower: HashSet<String> = HashSet::new();
    let mut verified_total_bytes: u64 = 0;

    for f in &offer.files {
        if !seen_indices.insert(f.index) {
            reject_tls_stream(
                &mut stream,
                offer.session_id,
                format!("Duplicate file index {}", f.index),
                false,
            )
            .await;
            return;
        }
        let sanitized = match sanitize_relative_path(&f.relative_path) {
            Ok(p) => p,
            Err(e) => {
                reject_tls_stream(
                    &mut stream,
                    offer.session_id,
                    format!("Rejected unsafe path: {e}"),
                    false,
                )
                .await;
                return;
            }
        };
        let rel_lower = sanitized_path_key_lower(&sanitized);
        if !seen_rel_lower.insert(rel_lower.clone()) {
            reject_tls_stream(
                &mut stream,
                offer.session_id,
                format!("Duplicate relative path '{}' in offer", f.relative_path),
                false,
            )
            .await;
            return;
        }
        let parts: Vec<String> = sanitized
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s.to_string_lossy().to_lowercase()),
                _ => None,
            })
            .collect();
        if parts.len() > 1 {
            let mut prefix = String::new();
            for part in &parts[..parts.len() - 1] {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(part);
                dir_prefixes_lower.insert(prefix.clone());
            }
        }

        match verified_total_bytes.checked_add(f.size) {
            Some(sum) => verified_total_bytes = sum,
            None => {
                reject_tls_stream(
                    &mut stream,
                    offer.session_id,
                    "Offer total size overflow",
                    false,
                )
                .await;
                return;
            }
        }
    }

    let mut seen_empty_dirs_lower: HashSet<String> = HashSet::with_capacity(offer.empty_dirs.len());
    for dir_rel in &offer.empty_dirs {
        let sanitized = match sanitize_relative_path(dir_rel) {
            Ok(p) => p,
            Err(e) => {
                reject_tls_stream(
                    &mut stream,
                    offer.session_id,
                    format!("Rejected unsafe folder path: {e}"),
                    false,
                )
                .await;
                return;
            }
        };
        let dir_lower = sanitized_path_key_lower(&sanitized);
        if !seen_empty_dirs_lower.insert(dir_lower) {
            reject_tls_stream(
                &mut stream,
                offer.session_id,
                format!("Duplicate directory path '{dir_rel}' in offer"),
                false,
            )
            .await;
            return;
        }
        let mut prefix = String::new();
        for comp in sanitized.components() {
            if let Component::Normal(part) = comp {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(&part.to_string_lossy().to_lowercase());
                dir_prefixes_lower.insert(prefix.clone());
            }
        }
    }

    for rel_lower in &seen_rel_lower {
        if dir_prefixes_lower.contains(rel_lower) {
            reject_tls_stream(
                &mut stream,
                offer.session_id,
                "Offer contains conflicting file and directory path",
                false,
            )
            .await;
            return;
        }
    }

    let reject_reason: Option<(&'static str, bool)> = {
        let sessions = manager.receive_sessions.read().await;
        if sessions.contains_key(&offer.session_id) {
            Some(("Session ID already active", false))
        } else if sessions.len() >= MAX_RECEIVE_SESSIONS {
            Some(("Too many active receive sessions", true))
        } else {
            None
        }
    };
    if let Some((reason, retryable)) = reject_reason {
        reject_tls_stream(&mut stream, offer.session_id, reason, retryable).await;
        return;
    }

    let Some((_ctrl_tx, mut ctrl_rx)) = manager
        .try_register_control(&offer.session_id, TransferDirection::Receive)
        .await
    else {
        reject_tls_stream(&mut stream, offer.session_id, "Session ID already active", false).await;
        return;
    };

    let mut offer = offer;
    offer.total_bytes = verified_total_bytes;
    offer.sender_name = sanitize_display_name(&offer.sender_name, "Peer", 64);

    let save_dir = manager.get_receive_dir().await;
    if let Err(e) = tokio::fs::create_dir_all(to_long_path(&save_dir)).await {
        reject_tls_stream(
            &mut stream,
            offer.session_id.clone(),
            format!("Receiver directory unavailable: {e}"),
            false,
        )
        .await;
        manager
            .cleanup_control(&offer.session_id, TransferDirection::Receive)
            .await;
        sink.on_error(TransferErrorEvent {
            session_id: offer.session_id,
            direction: "receive".to_string(),
            message: format!("Failed to create receive directory '{}': {e}", save_dir.display()),
            is_rejection: false,
        });
        return;
    }

    let negotiated_chunk_size = clamp_chunk_size(offer.preferred_chunk_size);
    let auto_accept = manager.get_auto_accept().await;

    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let sender_ip = peer_addr.ip().to_string();

    if !auto_accept {
        let req_event = IncomingTransferRequestEvent {
            session_id: offer.session_id.clone(),
            sender_id: offer.sender_id.clone(),
            sender_name: offer.sender_name.clone(),
            sender_ip,
            file_count: offer.files.len(),
            total_bytes: offer.total_bytes,
            files: offer.files.iter().take(80).cloned().collect(),
        };
        let (decision_tx, decision_rx) = oneshot::channel::<bool>();
        let queue_rejected = {
            let mut pending = manager.pending_offers.write().await;
            let same_ip_count = pending
                .values()
                .filter(|slot| slot.peer_ip == peer_addr.ip())
                .count();
            if pending.len() >= MAX_PENDING_OFFERS
                || same_ip_count >= MAX_PENDING_PER_IP
                || pending.contains_key(&offer.session_id)
            {
                true
            } else {
                pending.insert(
                    offer.session_id.clone(),
                    PendingOfferSlot {
                        tx: decision_tx,
                        event: req_event.clone(),
                        peer_ip: peer_addr.ip(),
                    },
                );
                false
            }
        };
        if queue_rejected {
            let _ = write_frame_timeout(
                &mut write_half,
                &Frame::Reject {
                    session_id: offer.session_id.clone(),
                    reason: "Too many pending transfer requests".to_string(),
                    retryable: true,
                },
            )
            .await;
            let _ = write_half.shutdown().await;
            manager
                .cleanup_control(&offer.session_id, TransferDirection::Receive)
                .await;
            return;
        }

        sink.on_incoming_request(req_event);

        // Pre-accept loop reads strictly control-sized frames directly (zero pre-accept buffering).
        let mut decision_rx = decision_rx;
        let offer_timeout = tokio::time::sleep(PENDING_OFFER_TIMEOUT);
        tokio::pin!(offer_timeout);

        let accepted = loop {
            tokio::select! {
                biased;
                res = &mut decision_rx => break res.unwrap_or(false),
                changed = ctrl_rx.changed() => {
                    if changed.is_err() || *ctrl_rx.borrow_and_update() == ControlState::Cancelled {
                        break false;
                    }
                }
                _ = &mut offer_timeout => {
                    break false;
                }
                frame_res = read_frame_bounded(&mut read_half, MAX_CONTROL_FRAME_PAYLOAD, false) => {
                    match frame_res {
                        Ok(Frame::Heartbeat { .. }) => {}
                        _ => {
                            manager.pending_offers.write().await.remove(&offer.session_id);
                            manager.cleanup_control(&offer.session_id, TransferDirection::Receive).await;
                            sink.on_incoming_closed(&offer.session_id);
                            return;
                        }
                    }
                }
            }
        };

        manager.pending_offers.write().await.remove(&offer.session_id);

        if !accepted {
            let _ = write_frame_timeout(
                &mut write_half,
                &Frame::Reject {
                    session_id: offer.session_id.clone(),
                    reason: "Rejected by user".to_string(),
                    retryable: false,
                },
            )
            .await;
            let _ = write_half.shutdown().await;
            manager
                .cleanup_control(&offer.session_id, TransferDirection::Receive)
                .await;
            sink.on_incoming_closed(&offer.session_id);
            return;
        }
    }

    if !offer.empty_dirs.is_empty() {
        let base_dir = save_dir.clone();
        let dirs_to_make = offer.empty_dirs.clone();
        let dir_create_res = tokio::task::spawn_blocking(move || {
            for rel in dirs_to_make {
                let sanitized = sanitize_relative_path(&rel).map_err(|e| e.to_string())?;
                let target = base_dir.join(sanitized);
                verify_no_symlink_under(&base_dir, &target)?;
                std::fs::create_dir_all(to_long_path(&target))
                    .map_err(|e| format!("Failed creating folder '{}': {e}", target.display()))?;
                verify_no_symlink_under(&base_dir, &target)?;
            }
            Ok::<(), String>(())
        })
        .await
        .unwrap_or_else(|e| Err(format!("Folder task panicked: {e}")));

        if let Err(e) = dir_create_res {
            let _ = write_frame_timeout(
                &mut write_half,
                &Frame::Reject {
                    session_id: offer.session_id.clone(),
                    reason: e.clone(),
                    retryable: false,
                },
            )
            .await;
            let _ = write_half.shutdown().await;
            manager
                .cleanup_control(&offer.session_id, TransferDirection::Receive)
                .await;
            sink.on_error(TransferErrorEvent {
                session_id: offer.session_id,
                direction: "receive".to_string(),
                message: e,
                is_rejection: false,
            });
            return;
        }
    }

    if *ctrl_rx.borrow_and_update() == ControlState::Cancelled
        || manager.is_session_cancelled(&offer.session_id).await
    {
        let _ = write_frame_timeout(
            &mut write_half,
            &Frame::Cancel {
                session_id: offer.session_id.clone(),
                reason: "Cancelled by receiver".to_string(),
            },
        )
        .await;
        let _ = write_half.shutdown().await;
        manager
            .cleanup_control(&offer.session_id, TransferDirection::Receive)
            .await;
        return;
    }

    let resume_token = match random_token_hex() {
        Ok(tok) => tok,
        Err(e) => {
            manager
                .cleanup_control(&offer.session_id, TransferDirection::Receive)
                .await;
            sink.on_error(TransferErrorEvent {
                session_id: offer.session_id,
                direction: "receive".to_string(),
                message: e,
                is_rejection: false,
            });
            return;
        }
    };
    let resume_token_hash: [u8; 32] = *blake3::hash(resume_token.as_bytes()).as_bytes();

    if let Err(e) = write_frame_timeout(
        &mut write_half,
        &Frame::Accept {
            session_id: offer.session_id.clone(),
            negotiated_chunk_size: negotiated_chunk_size as u32,
            capabilities: vec!["tls13".to_string(), "block-root-v3".to_string()],
            resume_token,
        },
    )
    .await
    {
        manager
            .cleanup_control(&offer.session_id, TransferDirection::Receive)
            .await;
        sink.on_error(TransferErrorEvent {
            session_id: offer.session_id,
            direction: "receive".to_string(),
            message: format!("Failed to send Accept frame: {e}"),
            is_rejection: false,
        });
        return;
    }
    drop(offer_permit);

    let chunk_pool = ChunkBufferPool::new(32);
    let (frame_rx, reader_handle) = spawn_frame_reader_pooled(
        read_half,
        32,
        negotiated_chunk_size,
        false,
        Some(chunk_pool.clone()),
    );

    let files_map: Arc<HashMap<u32, FileManifestEntry>> = Arc::new(
        offer
            .files
            .iter()
            .map(|f| (f.index, f.clone()))
            .collect(),
    );

    let (gen_tx, gen_rx) = watch::channel(1u64);
    let session_lock = Arc::new(Mutex::new(()));
    let session_guard = Arc::clone(&session_lock).lock_owned().await;

    let receive_meta = ReceiveSessionMeta {
        session_id: offer.session_id.clone(),
        peer_pubkey,
        sender_name: offer.sender_name,
        resume_token_hash,
        save_dir,
        negotiated_chunk_size,
        files_order: offer.files,
        files_map,
        total_bytes: offer.total_bytes,
        should_persist: offer.total_bytes >= METADATA_SAVE_MIN_FILE_BYTES,
        completed_files: HashMap::new(),
        completed_bytes: 0,
        file_block_hashes: HashMap::new(),
        active_part_path: None,
        last_preempt_at: None,
        session_lock,
        gen_tx,
        sink: Arc::clone(&sink),
        created_at_unix: now_unix_secs(),
        last_activity: Instant::now(),
        completion_emitted: false,
        last_file_name: String::new(),
        last_file_index: 0,
    };
    let meta_arc = Arc::new(Mutex::new(receive_meta));

    let inserted = {
        use std::collections::hash_map::Entry;
        let mut sessions = manager.receive_sessions.write().await;
        if sessions.len() >= MAX_RECEIVE_SESSIONS {
            false
        } else if let Entry::Vacant(v) = sessions.entry(offer.session_id.clone()) {
            v.insert(Arc::clone(&meta_arc));
            true
        } else {
            false
        }
    };
    if !inserted {
        drop(session_guard);
        manager
            .cleanup_control(&offer.session_id, TransferDirection::Receive)
            .await;
        reader_handle.abort();
        return;
    }

    let _ = persist_session_snapshot(&manager, &meta_arc, &sink, &offer.session_id).await;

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
        chunk_pool,
        ActiveReceiveFile::None,
    )
    .await;
}

async fn handle_recently_completed_resume(
    mut stream: TlsStream<TcpStream>,
    file_index: u32,
    entry_size: u64,
    verified_hash: [u8; 32],
    resume_permit: OwnedSemaphorePermit,
) {
    if write_frame_timeout(
        &mut stream,
        &Frame::ResumeAck {
            file_index,
            offset: entry_size,
            tail_block_hash: None,
        },
    )
    .await
    .is_err()
    {
        return;
    }
    drop(resume_permit);

    let deadline = tokio::time::Instant::now() + IDLE_READ_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            let _ = stream.shutdown().await;
            return;
        }
        match tokio::time::timeout(
            remaining,
            read_frame_bounded(&mut stream, MAX_CONTROL_FRAME_PAYLOAD, false),
        )
        .await
        {
            Ok(Ok(Frame::FileEnd {
                file_index: end_idx,
                blake3_hash,
            })) if end_idx == file_index && constant_time_eq(&blake3_hash, &verified_hash) => {
                let _ = write_frame_timeout(&mut stream, &Frame::VerifyOk { file_index }).await;
                let _ = stream.shutdown().await;
                return;
            }
            Ok(Ok(Frame::FileEnd { .. })) => {
                let _ = write_frame_timeout(
                    &mut stream,
                    &Frame::VerifyErr {
                        file_index,
                        message: "BLAKE3 hash mismatch on completed file verification".to_string(),
                    },
                )
                .await;
                let _ = stream.shutdown().await;
                return;
            }
            Ok(Ok(Frame::Heartbeat { .. } | Frame::Pause { .. } | Frame::Unpause { .. })) => {
                continue;
            }
            _ => {
                let _ = stream.shutdown().await;
                return;
            }
        }
    }
}

async fn rollback_store_loaded_session(
    manager: &TransferManager,
    meta_arc: &Arc<Mutex<ReceiveSessionMeta>>,
    session_id: &str,
    my_gen: u64,
) {
    let should_remove = {
        let meta = meta_arc.lock().await;
        let same = *meta.gen_tx.borrow() == my_gen;
        same
    };
    if should_remove {
        {
            let mut sessions = manager.receive_sessions.write().await;
            if let Some(cur) = sessions.get(session_id) {
                if Arc::ptr_eq(cur, meta_arc) {
                    sessions.remove(session_id);
                }
            }
        }
        manager
            .cleanup_control(session_id, TransferDirection::Receive)
            .await;
    }
}

async fn cancel_resume_handshake(
    manager: &TransferManager,
    meta_arc: &Arc<Mutex<ReceiveSessionMeta>>,
    session_id: &str,
    stream: &mut TlsStream<TcpStream>,
    part_path_override: Option<PathBuf>,
) {
    let (fname, fidx, completed_bytes, meta_part, sink, total_files, total_bytes, sender_name) = {
        let mut meta = meta_arc.lock().await;
        (
            meta.last_file_name.clone(),
            meta.last_file_index,
            meta.completed_bytes,
            meta.active_part_path.take(),
            Arc::clone(&meta.sink),
            meta.files_order.len() as u32,
            meta.total_bytes,
            meta.sender_name.clone(),
        )
    };
    let _ = write_frame_timeout(
        stream,
        &Frame::Cancel {
            session_id: session_id.to_string(),
            reason: "Transfer was cancelled".to_string(),
        },
    )
    .await;
    let _ = stream.shutdown().await;
    if let Some(p) = part_path_override {
        remove_file_with_retry(&p).await;
    }
    if let Some(p) = meta_part {
        remove_file_with_retry(&p).await;
    }
    manager.mark_session_cancelled(session_id).await;
    let mut progress =
        ProgressTracker::new(session_id, "receive", &sender_name, total_files, total_bytes);
    progress.emit_forced(
        &sink,
        &fname,
        fidx,
        completed_bytes,
        TransferStatus::Cancelled,
    );
    manager.cleanup_receive_session(session_id).await;
}

async fn authenticate_existing_meta(
    meta_arc: &Arc<Mutex<ReceiveSessionMeta>>,
    peer_pubkey: [u8; 32],
    token_hash: [u8; 32],
    file_index: u32,
) -> Result<
    (
        u64,
        watch::Receiver<u64>,
        Arc<Mutex<()>>,
        PathBuf,
        usize,
        FileManifestEntry,
    ),
    (String, bool),
> {
    let mut meta = meta_arc.lock().await;
    if !constant_time_eq(&peer_pubkey, &meta.peer_pubkey)
        || !constant_time_eq(&token_hash, &meta.resume_token_hash)
    {
        return Err(("Resume authentication failed".to_string(), false));
    }
    let Some(entry) = meta.files_map.get(&file_index).cloned() else {
        return Err((format!("Unknown file_index {file_index} for resume"), false));
    };
    if meta
        .last_preempt_at
        .is_some_and(|last| last.elapsed() < PREEMPT_MIN_INTERVAL)
    {
        return Err((
            "Resume preemption rate limited; retry shortly".to_string(),
            true,
        ));
    }
    meta.last_preempt_at = Some(Instant::now());
    meta.last_activity = Instant::now();
    meta.last_file_name = entry.relative_path.clone();
    meta.last_file_index = entry.index;
    let next_gen = *meta.gen_tx.borrow() + 1;
    meta.gen_tx.send_replace(next_gen);
    let gen_rx = meta.gen_tx.subscribe();
    Ok((
        next_gen,
        gen_rx,
        Arc::clone(&meta.session_lock),
        meta.save_dir.clone(),
        meta.negotiated_chunk_size,
        entry,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn handle_resume_connection(
    manager: Arc<TransferManager>,
    mut stream: TlsStream<TcpStream>,
    peer_pubkey: [u8; 32],
    session_id: String,
    file_index: u32,
    resume_token: String,
    resume_permit: OwnedSemaphorePermit,
    sink: Arc<dyn TransferEventSink>,
) {
    if Uuid::parse_str(&session_id).is_err() {
        reject_tls_stream(&mut stream, session_id, "Invalid session ID format", false).await;
        return;
    }

    if manager.is_session_cancelled(&session_id).await {
        let _ = write_frame_timeout(
            &mut stream,
            &Frame::Cancel {
                session_id,
                reason: "Transfer was cancelled".to_string(),
            },
        )
        .await;
        let _ = stream.shutdown().await;
        return;
    }

    let token_hash: [u8; 32] = *blake3::hash(resume_token.as_bytes()).as_bytes();

    let existing_meta = {
        let sessions = manager.receive_sessions.read().await;
        sessions.get(&session_id).cloned()
    };

    let (
        meta_arc,
        inserted_from_store,
        my_gen,
        gen_rx,
        session_lock,
        save_dir,
        negotiated_chunk_size,
        entry,
    ) = if let Some(meta_arc) = existing_meta {
        match authenticate_existing_meta(&meta_arc, peer_pubkey, token_hash, file_index).await {
            Ok((my_gen, gen_rx, session_lock, save_dir, negotiated_chunk_size, entry)) => (
                meta_arc,
                false,
                my_gen,
                gen_rx,
                session_lock,
                save_dir,
                negotiated_chunk_size,
                entry,
            ),
            Err((reason, retryable)) => {
                reject_tls_stream(&mut stream, session_id, reason, retryable).await;
                return;
            }
        }
    } else {
        let loaded = match manager.session_store.load_async(&session_id).await {
            Ok(opt) => opt,
            Err(e) => {
                eprintln!("[transfer] Failed to load session {session_id}: {e}");
                None
            }
        };

        let Some(stored) = loaded else {
            let recent_check = {
                let recent = manager.recently_completed.read().await;
                recent.get(&session_id).map(|done| {
                    (
                        constant_time_eq(&peer_pubkey, &done.peer_pubkey)
                            && constant_time_eq(&token_hash, &done.resume_token_hash),
                        done.completed_files.get(&file_index).copied(),
                    )
                })
            };
            if let Some((auth_ok, maybe_entry)) = recent_check {
                if !auth_ok {
                    reject_tls_stream(
                        &mut stream,
                        session_id,
                        "Resume authentication failed",
                        false,
                    )
                    .await;
                    return;
                }
                let Some((entry_size, verified_hash)) = maybe_entry else {
                    reject_tls_stream(
                        &mut stream,
                        session_id,
                        format!("Unknown file_index {file_index} for completed session"),
                        false,
                    )
                    .await;
                    return;
                };
                handle_recently_completed_resume(
                    stream,
                    file_index,
                    entry_size,
                    verified_hash,
                    resume_permit,
                )
                .await;
                return;
            }
            reject_tls_stream(
                &mut stream,
                session_id,
                "Transfer session not found on receiver",
                false,
            )
            .await;
            return;
        };

        let Ok(stored_pk) = hex_to_bytes::<32>(&stored.peer_pubkey_hex) else {
            reject_tls_stream(&mut stream, session_id, "Corrupt stored peer key", false).await;
            return;
        };
        let Ok(stored_tok_hash) = hex_to_bytes::<32>(&stored.resume_token_hash_hex) else {
            reject_tls_stream(&mut stream, session_id, "Corrupt stored resume token", false)
                .await;
            return;
        };

        if !constant_time_eq(&peer_pubkey, &stored_pk)
            || !constant_time_eq(&token_hash, &stored_tok_hash)
        {
            reject_tls_stream(
                &mut stream,
                session_id,
                "Resume authentication failed",
                false,
            )
            .await;
            return;
        }

        let files_map: Arc<HashMap<u32, FileManifestEntry>> = Arc::new(
            stored
                .files
                .iter()
                .map(|f| (f.index, f.clone()))
                .collect(),
        );
        let Some(entry) = files_map.get(&file_index).cloned() else {
            reject_tls_stream(
                &mut stream,
                session_id,
                format!("Unknown file_index {file_index} for resume"),
                false,
            )
            .await;
            return;
        };

        if manager.receive_sessions.read().await.len() >= MAX_RECEIVE_SESSIONS {
            reject_tls_stream(
                &mut stream,
                session_id,
                "Too many active receive sessions",
                true,
            )
            .await;
            return;
        }

        if !stored.completed_files.contains_key(&file_index) {
            let sanitized = match sanitize_relative_path(&entry.relative_path) {
                Ok(p) => p,
                Err(e) => {
                    reject_tls_stream(
                        &mut stream,
                        session_id,
                        format!("Unsafe relative path: {e}"),
                        false,
                    )
                    .await;
                    return;
                }
            };
            let base = stored.save_dir.clone();
            let final_path = base.join(&sanitized);
            let part_path = staging_part_path(&base, &session_id, file_index);
            let plain_part = plain_staging_part_path(&base, &part_path);
            let symlink_res = tokio::task::spawn_blocking(move || {
                verify_no_symlink_under(&base, &final_path)?;
                verify_no_symlink_under(&base, &plain_part)
            })
            .await
            .unwrap_or_else(|e| Err(format!("Symlink check failed: {e}")));
            if let Err(e) = symlink_res {
                reject_tls_stream(&mut stream, session_id, e, false).await;
                return;
            }
        }

        let (gen_tx, gen_rx) = watch::channel(1u64);
        let session_lock = Arc::new(Mutex::new(()));
        let total_bytes: u64 = stored
            .files
            .iter()
            .fold(0u64, |acc, f| acc.saturating_add(f.size));
        let negotiated_chunk_size = clamp_chunk_size(stored.negotiated_chunk_size);
        let save_dir = stored.save_dir.clone();

        let recovered = Arc::new(Mutex::new(ReceiveSessionMeta {
            session_id: stored.session_id,
            peer_pubkey: stored_pk,
            sender_name: stored.sender_name,
            resume_token_hash: stored_tok_hash,
            save_dir: stored.save_dir,
            negotiated_chunk_size,
            files_order: stored.files,
            files_map,
            total_bytes,
            should_persist: true,
            completed_files: stored.completed_files,
            completed_bytes: stored.completed_bytes,
            file_block_hashes: stored.file_block_hashes,
            active_part_path: None,
            last_preempt_at: Some(Instant::now()),
            session_lock: Arc::clone(&session_lock),
            gen_tx,
            sink: Arc::clone(&sink),
            created_at_unix: stored.created_at_unix,
            last_activity: Instant::now(),
            completion_emitted: false,
            last_file_name: entry.relative_path.clone(),
            last_file_index: entry.index,
        }));

        enum InsertResult {
            Inserted,
            Existing(Arc<Mutex<ReceiveSessionMeta>>),
            Full,
        }
        let insert_res = {
            use std::collections::hash_map::Entry;
            let mut sessions = manager.receive_sessions.write().await;
            let current_len = sessions.len();
            match sessions.entry(session_id.clone()) {
                Entry::Occupied(o) => InsertResult::Existing(Arc::clone(o.get())),
                Entry::Vacant(v) => {
                    if current_len >= MAX_RECEIVE_SESSIONS {
                        InsertResult::Full
                    } else {
                        v.insert(Arc::clone(&recovered));
                        InsertResult::Inserted
                    }
                }
            }
        };

        match insert_res {
            InsertResult::Inserted => (
                recovered,
                true,
                1u64,
                gen_rx,
                session_lock,
                save_dir,
                negotiated_chunk_size,
                entry,
            ),
            InsertResult::Full => {
                reject_tls_stream(
                    &mut stream,
                    session_id,
                    "Too many active receive sessions",
                    true,
                )
                .await;
                return;
            }
            InsertResult::Existing(existing_arc) => {
                match authenticate_existing_meta(&existing_arc, peer_pubkey, token_hash, file_index)
                    .await
                {
                    Ok((
                        my_gen,
                        gen_rx,
                        session_lock,
                        save_dir,
                        negotiated_chunk_size,
                        entry,
                    )) => (
                        existing_arc,
                        false,
                        my_gen,
                        gen_rx,
                        session_lock,
                        save_dir,
                        negotiated_chunk_size,
                        entry,
                    ),
                    Err((reason, retryable)) => {
                        reject_tls_stream(&mut stream, session_id, reason, retryable).await;
                        return;
                    }
                }
            }
        }
    };

    let mut ctrl_rx = manager
        .subscribe_control(&session_id, TransferDirection::Receive)
        .await;
    if manager.is_session_cancelled(&session_id).await
        || *ctrl_rx.borrow_and_update() == ControlState::Cancelled
    {
        cancel_resume_handshake(&manager, &meta_arc, &session_id, &mut stream, None).await;
        return;
    }

    let session_guard = session_lock.lock_owned().await;

    if manager.is_session_cancelled(&session_id).await
        || *ctrl_rx.borrow_and_update() == ControlState::Cancelled
    {
        cancel_resume_handshake(&manager, &meta_arc, &session_id, &mut stream, None).await;
        return;
    }

    let (already_done_hash, stored_blocks, preempted) = {
        let meta = meta_arc.lock().await;
        if *meta.gen_tx.borrow() != my_gen {
            (None, Vec::new(), true)
        } else {
            (
                meta.completed_files.get(&file_index).copied(),
                meta.file_block_hashes
                    .get(&file_index)
                    .cloned()
                    .unwrap_or_default(),
                false,
            )
        }
    };
    if preempted {
        let _ = stream.shutdown().await;
        return;
    }

    let (active_file, resume_offset, tail_block_hash) = if let Some(verified_hash) =
        already_done_hash
    {
        let offset = entry.size;
        (
            ActiveReceiveFile::AlreadyCompleted {
                entry,
                verified_hash,
            },
            offset,
            None,
        )
    } else {
        let sanitized = match sanitize_relative_path(&entry.relative_path) {
            Ok(p) => p,
            Err(e) => {
                if inserted_from_store {
                    rollback_store_loaded_session(&manager, &meta_arc, &session_id, my_gen).await;
                }
                reject_tls_stream(
                    &mut stream,
                    session_id,
                    format!("Unsafe relative path: {e}"),
                    false,
                )
                .await;
                return;
            }
        };
        let final_path = save_dir.join(&sanitized);
        let part_path = staging_part_path(&save_dir, &session_id, file_index);
        let plain_part = plain_staging_part_path(&save_dir, &part_path);
        if let Err(e) = {
            let base = save_dir.clone();
            let tgt = final_path.clone();
            let p_tgt = plain_part;
            tokio::task::spawn_blocking(move || {
                verify_no_symlink_under(&base, &tgt)?;
                verify_no_symlink_under(&base, &p_tgt)
            })
            .await
            .unwrap_or_else(|e| Err(format!("Symlink check failed: {e}")))
        } {
            if inserted_from_store {
                rollback_store_loaded_session(&manager, &meta_arc, &session_id, my_gen).await;
            }
            reject_tls_stream(&mut stream, session_id, e, false).await;
            return;
        }

        let part_exists = match tokio::fs::try_exists(to_long_path(&part_path)).await {
            Ok(b) => b,
            Err(e) => {
                if inserted_from_store {
                    rollback_store_loaded_session(&manager, &meta_arc, &session_id, my_gen).await;
                }
                reject_tls_stream(
                    &mut stream,
                    session_id,
                    format!("Failed to inspect staging .part: {e}"),
                    false,
                )
                .await;
                return;
            }
        };
        let mut part_file = if part_exists {
            match open_part_file_existing(&part_path).await {
                Ok(f) => f,
                Err(e) => {
                    if inserted_from_store {
                        rollback_store_loaded_session(&manager, &meta_arc, &session_id, my_gen)
                            .await;
                    }
                    reject_tls_stream(
                        &mut stream,
                        session_id,
                        format!("Failed to open .part file: {e}"),
                        false,
                    )
                    .await;
                    return;
                }
            }
        } else if stored_blocks.is_empty() {
            if let Err(e) = ensure_staging_dir(&save_dir).await {
                if inserted_from_store {
                    rollback_store_loaded_session(&manager, &meta_arc, &session_id, my_gen).await;
                }
                reject_tls_stream(
                    &mut stream,
                    session_id,
                    format!("Failed to create staging folder: {e}"),
                    false,
                )
                .await;
                return;
            }
            match open_part_file_new(&part_path).await {
                Ok(f) => f,
                Err(e) => {
                    if inserted_from_store {
                        rollback_store_loaded_session(&manager, &meta_arc, &session_id, my_gen)
                            .await;
                    }
                    reject_tls_stream(
                        &mut stream,
                        session_id,
                        format!("Failed to create .part file: {e}"),
                        false,
                    )
                    .await;
                    return;
                }
            }
        } else {
            if inserted_from_store {
                rollback_store_loaded_session(&manager, &meta_arc, &session_id, my_gen).await;
            }
            reject_tls_stream(
                &mut stream,
                session_id,
                "Staging .part file is missing for resume",
                false,
            )
            .await;
            return;
        };

        let current_len = match part_file.metadata().await {
            Ok(m) => m.len(),
            Err(e) => {
                drop(part_file);
                if inserted_from_store {
                    rollback_store_loaded_session(&manager, &meta_arc, &session_id, my_gen).await;
                }
                reject_tls_stream(
                    &mut stream,
                    session_id,
                    format!("Failed to read .part metadata: {e}"),
                    false,
                )
                .await;
                return;
            }
        };
        let clamped_len = current_len.min(entry.size);
        let max_blocks_on_disk = (clamped_len / (BLOCK_SIZE as u64)) as usize;
        let mut valid_blocks = max_blocks_on_disk.min(stored_blocks.len());

        let mut verified_tail_hash: Option<[u8; 32]> = None;
        if valid_blocks > 0 {
            let tail_idx = (valid_blocks - 1) as u64;
            let expected_tail = stored_blocks[valid_blocks - 1];
            let cancel_flag = Arc::new(AtomicBool::new(false));
            let cancel_watcher = Arc::clone(&cancel_flag);
            let mut gen_watch = gen_rx.clone();
            let mut ctrl_watch = ctrl_rx.clone();
            let abort_task = tokio::spawn(async move {
                tokio::select! {
                    _ = gen_watch.changed() => {
                        cancel_watcher.store(true, Ordering::Relaxed);
                    }
                    _ = ctrl_watch.changed() => {
                        if *ctrl_watch.borrow() == ControlState::Cancelled {
                            cancel_watcher.store(true, Ordering::Relaxed);
                        }
                    }
                }
            });

            let path_for_hash = to_long_path(&part_path);
            let hash_res = tokio::task::spawn_blocking(move || {
                hash_single_block_sync(&path_for_hash, tail_idx, &cancel_flag)
            })
            .await;
            abort_task.abort();

            match hash_res {
                Ok(Ok(actual)) if constant_time_eq(&actual, &expected_tail) => {
                    verified_tail_hash = Some(actual);
                }
                Ok(Ok(_)) => {
                    valid_blocks = 0;
                    verified_tail_hash = None;
                }
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::Interrupted => {
                    drop(part_file);
                    if manager.is_session_cancelled(&session_id).await
                        || *ctrl_rx.borrow_and_update() == ControlState::Cancelled
                    {
                        cancel_resume_handshake(
                            &manager,
                            &meta_arc,
                            &session_id,
                            &mut stream,
                            Some(part_path),
                        )
                        .await;
                    }
                    return;
                }
                _ => {
                    valid_blocks = 0;
                    verified_tail_hash = None;
                }
            }
        }

        if manager.is_session_cancelled(&session_id).await
            || *ctrl_rx.borrow_and_update() == ControlState::Cancelled
        {
            drop(part_file);
            cancel_resume_handshake(
                &manager,
                &meta_arc,
                &session_id,
                &mut stream,
                Some(part_path),
            )
            .await;
            return;
        }
        let preempted = {
            let meta = meta_arc.lock().await;
            let diff = *meta.gen_tx.borrow() != my_gen;
            diff
        };
        if preempted {
            drop(part_file);
            return;
        }

        let offset = (valid_blocks as u64) * (BLOCK_SIZE as u64);
        if let Err(e) = part_file.set_len(offset).await {
            drop(part_file);
            if inserted_from_store {
                rollback_store_loaded_session(&manager, &meta_arc, &session_id, my_gen).await;
            }
            reject_tls_stream(
                &mut stream,
                session_id,
                format!("Failed to truncate .part file: {e}"),
                false,
            )
            .await;
            return;
        }
        if let Err(e) = part_file.seek(SeekFrom::Start(offset)).await {
            drop(part_file);
            if inserted_from_store {
                rollback_store_loaded_session(&manager, &meta_arc, &session_id, my_gen).await;
            }
            reject_tls_stream(
                &mut stream,
                session_id,
                format!("Failed to seek .part file: {e}"),
                false,
            )
            .await;
            return;
        }

        let prefix_blocks = stored_blocks[..valid_blocks].to_vec();
        let acc = Box::new(BlockDigestAccumulator::from_prefix(prefix_blocks.clone()));

        {
            let mut meta = meta_arc.lock().await;
            if *meta.gen_tx.borrow() != my_gen {
                drop(meta);
                drop(part_file);
                return;
            }
            meta.active_part_path = Some(part_path.clone());
            meta.file_block_hashes.insert(file_index, prefix_blocks);
            meta.last_file_name = entry.relative_path.clone();
            meta.last_file_index = entry.index;
            meta.last_activity = Instant::now();
        }

        (
            ActiveReceiveFile::Writing {
                entry,
                final_path,
                part_path,
                file: part_file,
                acc,
                offset,
            },
            offset,
            verified_tail_hash,
        )
    };

    let chunk_pool = ChunkBufferPool::new(32);
    let (read_half, mut write_half) = tokio::io::split(stream);
    let (frame_rx, reader_handle) = spawn_frame_reader_pooled(
        read_half,
        32,
        negotiated_chunk_size,
        false,
        Some(chunk_pool.clone()),
    );

    if write_frame_timeout(
        &mut write_half,
        &Frame::ResumeAck {
            file_index,
            offset: resume_offset,
            tail_block_hash,
        },
    )
    .await
    .is_err()
    {
        reader_handle.abort();
        let is_preempted = {
            let meta = meta_arc.lock().await;
            let diff = *meta.gen_tx.borrow() != my_gen;
            diff
        };
        if is_preempted {
            active_file.flush_and_drop().await;
            return;
        }
        let (sender_name, save_dir_c, files_map_c, total_files, total_bytes, completed_bytes, sink_c) = {
            let meta = meta_arc.lock().await;
            (
                meta.sender_name.clone(),
                meta.save_dir.clone(),
                Arc::clone(&meta.files_map),
                meta.files_order.len() as u32,
                meta.total_bytes,
                meta.completed_bytes,
                Arc::clone(&meta.sink),
            )
        };
        let ctx = ReceiverSessionCtx {
            manager,
            meta_arc,
            session_id: session_id.clone(),
            sender_name: sender_name.clone(),
            save_dir: save_dir_c,
            files_map: files_map_c,
            total_files,
            total_bytes,
            sink: sink_c,
            chunk_pool,
        };
        let mut progress =
            ProgressTracker::new(&session_id, "receive", &sender_name, total_files, total_bytes);
        disconnect_receiver_session(
            &ctx,
            &mut write_half,
            &reader_handle,
            &mut ctrl_rx,
            active_file,
            &mut progress,
            completed_bytes,
        )
        .await;
        return;
    }
    drop(resume_permit);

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
        chunk_pool,
        active_file,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_file_start(
    ctx: &ReceiverSessionCtx,
    staging_dir_ready: &mut bool,
    created_dirs: &mut HashSet<PathBuf>,
    active: &mut ActiveReceiveFile,
    ctrl_rx: &watch::Receiver<ControlState>,
    remote_paused: bool,
    write_half: &mut TlsWriteHalf,
    reader_handle: &tokio::task::JoinHandle<()>,
    progress: &mut ProgressTracker,
    completed_bytes: u64,
    file_index: u32,
    relative_path: String,
    total_size: u64,
) -> bool {
    if matches!(active, ActiveReceiveFile::Writing { .. }) {
        let msg = "Received FileStart before finishing active file".to_string();
        fail_receiver_session(
            ctx,
            write_half,
            reader_handle,
            active,
            progress,
            &relative_path,
            file_index,
            completed_bytes,
            msg,
        )
        .await;
        return false;
    }

    let entry = match ctx.files_map.get(&file_index).cloned() {
        Some(e) if e.relative_path == relative_path && e.size == total_size => e,
        Some(_) => {
            let msg = format!(
                "FileStart metadata mismatch against approved manifest for index {file_index}"
            );
            fail_receiver_session(
                ctx,
                write_half,
                reader_handle,
                active,
                progress,
                &relative_path,
                file_index,
                completed_bytes,
                msg,
            )
            .await;
            return false;
        }
        None => {
            let msg = format!(
                "Rejected unapproved file index {file_index} ('{relative_path}')"
            );
            fail_receiver_session(
                ctx,
                write_half,
                reader_handle,
                active,
                progress,
                &relative_path,
                file_index,
                completed_bytes,
                msg,
            )
            .await;
            return false;
        }
    };

    let already_done = {
        let meta = ctx.meta_arc.lock().await;
        meta.completed_files.contains_key(&file_index)
    };
    if already_done {
        let msg = format!("Duplicate FileStart for already-completed index {file_index}");
        fail_receiver_session(
            ctx,
            write_half,
            reader_handle,
            active,
            progress,
            &entry.relative_path,
            file_index,
            completed_bytes,
            msg,
        )
        .await;
        return false;
    }

    let sanitized = match sanitize_relative_path(&entry.relative_path) {
        Ok(p) => p,
        Err(e) => {
            let msg = format!("Unsafe relative path '{}': {e}", entry.relative_path);
            fail_receiver_session(
                ctx,
                write_half,
                reader_handle,
                active,
                progress,
                &entry.relative_path,
                file_index,
                completed_bytes,
                msg,
            )
            .await;
            return false;
        }
    };

    let final_path = ctx.save_dir.join(&sanitized);
    if let Some(parent) = final_path.parent() {
        if !created_dirs.contains(parent) {
            let base = ctx.save_dir.clone();
            let par = parent.to_path_buf();
            let dir_res = tokio::task::spawn_blocking(move || {
                verify_no_symlink_under(&base, &par)?;
                let par_long = to_long_path(&par);
                std::fs::create_dir_all(&par_long)
                    .map_err(|e| format!("Failed to create folder '{}': {e}", par.display()))?;
                verify_no_symlink_under(&base, &par)
            })
            .await
            .unwrap_or_else(|e| Err(format!("Dir creation task panicked: {e}")));

            if let Err(msg) = dir_res {
                fail_receiver_session(
                    ctx,
                    write_half,
                    reader_handle,
                    active,
                    progress,
                    &entry.relative_path,
                    file_index,
                    completed_bytes,
                    msg,
                )
                .await;
                return false;
            }
            created_dirs.insert(parent.to_path_buf());
        }
    }

    if !*staging_dir_ready {
        if let Err(msg) = ensure_staging_dir(&ctx.save_dir).await {
            fail_receiver_session(
                ctx,
                write_half,
                reader_handle,
                active,
                progress,
                &entry.relative_path,
                file_index,
                completed_bytes,
                msg,
            )
            .await;
            return false;
        }
        *staging_dir_ready = true;
    }

    let part_path = staging_part_path(&ctx.save_dir, &ctx.session_id, file_index);
    let part_file = match open_part_file_new(&part_path).await {
        Ok(f) => f,
        Err(e) => {
            let msg = format!("Failed to create '{}': {e}", part_path.display());
            fail_receiver_session(
                ctx,
                write_half,
                reader_handle,
                active,
                progress,
                &entry.relative_path,
                file_index,
                completed_bytes,
                msg,
            )
            .await;
            return false;
        }
    };

    {
        let mut meta = ctx.meta_arc.lock().await;
        meta.active_part_path = Some(part_path.clone());
        meta.file_block_hashes.remove(&file_index);
        meta.last_file_name = entry.relative_path.clone();
        meta.last_file_index = entry.index;
        meta.last_activity = Instant::now();
    }

    if *ctrl_rx.borrow() == ControlState::Paused {
        progress.emit_forced_with_pause(
            &ctx.sink,
            &entry.relative_path,
            entry.index,
            completed_bytes,
            TransferStatus::Paused,
            Some("local"),
        );
    } else if remote_paused {
        progress.emit_forced_with_pause(
            &ctx.sink,
            &entry.relative_path,
            entry.index,
            completed_bytes,
            TransferStatus::Paused,
            Some("remote"),
        );
    } else {
        progress.maybe_emit(
            &ctx.sink,
            &entry.relative_path,
            entry.index,
            completed_bytes,
            TransferStatus::Transferring,
        );
    }

    *active = ActiveReceiveFile::Writing {
        entry,
        final_path,
        part_path,
        file: part_file,
        acc: Box::new(BlockDigestAccumulator::new()),
        offset: 0,
    };
    true
}

#[allow(clippy::too_many_arguments)]
async fn handle_chunk(
    ctx: &ReceiverSessionCtx,
    active: &mut ActiveReceiveFile,
    ctrl_rx: &watch::Receiver<ControlState>,
    remote_paused: &mut bool,
    write_half: &mut TlsWriteHalf,
    reader_handle: &tokio::task::JoinHandle<()>,
    progress: &mut ProgressTracker,
    completed_bytes: u64,
    last_session_save: &mut Instant,
    files_since_save: &mut usize,
    offset: u64,
    payload: Vec<u8>,
) -> bool {
    let mut new_block_checkpoint: Option<(u32, [u8; 32])> = None;
    let chunk_err: Option<(String, u32, String)> = match active {
        ActiveReceiveFile::Writing {
            entry,
            file,
            acc,
            offset: cur_offset,
            ..
        } => {
            if offset != *cur_offset {
                ctx.chunk_pool.put(payload);
                Some((
                    format!(
                        "Chunk offset mismatch for '{}': expected {}, got {}",
                        entry.relative_path, *cur_offset, offset
                    ),
                    entry.index,
                    entry.relative_path.clone(),
                ))
            } else {
                let payload_len = payload.len() as u64;
                let new_end = offset.saturating_add(payload_len);
                if new_end > entry.size {
                    ctx.chunk_pool.put(payload);
                    Some((
                        format!(
                            "Received bytes exceed declared file size for '{}'",
                            entry.relative_path
                        ),
                        entry.index,
                        entry.relative_path.clone(),
                    ))
                } else if let Err(e) = file.write_all(&payload).await {
                    ctx.chunk_pool.put(payload);
                    Some((
                        format!("Disk write error for '{}': {e}", entry.relative_path),
                        entry.index,
                        entry.relative_path.clone(),
                    ))
                } else {
                    let prev_blocks = acc.completed_count();
                    acc.update(&payload);
                    ctx.chunk_pool.put(payload);

                    if entry.size >= METADATA_SAVE_MIN_FILE_BYTES
                        && acc.completed_count() > prev_blocks
                    {
                        if let Some(block_hash) = acc.last_completed_block() {
                            new_block_checkpoint = Some((entry.index, block_hash));
                        }
                    }
                    *cur_offset = new_end;

                    if *ctrl_rx.borrow() == ControlState::Running {
                        if *remote_paused {
                            *remote_paused = false;
                            progress.reset_speed_window();
                            progress.emit_forced(
                                &ctx.sink,
                                &entry.relative_path,
                                entry.index,
                                completed_bytes.saturating_add(*cur_offset),
                                TransferStatus::Transferring,
                            );
                        } else {
                            progress.record_bytes(payload_len);
                            progress.maybe_emit(
                                &ctx.sink,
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
        _ => {
            ctx.chunk_pool.put(payload);
            Some((
                "Received Chunk without active FileStart".to_string(),
                0,
                String::new(),
            ))
        }
    };

    if let Some((fidx, block_hash)) = new_block_checkpoint {
        {
            let mut meta = ctx.meta_arc.lock().await;
            meta.file_block_hashes
                .entry(fidx)
                .or_default()
                .push(block_hash);
            meta.last_activity = Instant::now();
        }
        if persist_session_snapshot(&ctx.manager, &ctx.meta_arc, &ctx.sink, &ctx.session_id).await {
            *last_session_save = Instant::now();
            *files_since_save = 0;
        }
    }

    if let Some((msg, fidx, fname)) = chunk_err {
        fail_receiver_session(
            ctx,
            write_half,
            reader_handle,
            active,
            progress,
            &fname,
            fidx,
            completed_bytes,
            msg,
        )
        .await;
        return false;
    }

    true
}

#[allow(clippy::too_many_arguments)]
async fn finish_completed_session(
    ctx: &ReceiverSessionCtx,
    write_half: &mut TlsWriteHalf,
    reader_handle: &tokio::task::JoinHandle<()>,
    progress: &mut ProgressTracker,
    last_rel_path: &str,
    file_index: u32,
    should_emit_completed: bool,
    recently_completed: RecentlyCompletedSession,
) {
    let _ = write_half.shutdown().await;
    reader_handle.abort();
    if should_emit_completed {
        progress.emit_forced(
            &ctx.sink,
            last_rel_path,
            file_index,
            ctx.total_bytes,
            TransferStatus::Completed,
        );
        ctx.sink.on_completed(TransferCompletedEvent {
            session_id: ctx.session_id.clone(),
            direction: "receive".to_string(),
            peer_name: ctx.sender_name.clone(),
            file_count: ctx.total_files as usize,
            total_bytes: ctx.total_bytes,
            save_dir: Some(ctx.save_dir.to_string_lossy().to_string()),
        });
    }
    ctx.manager
        .mark_receive_session_completed(&ctx.session_id, recently_completed)
        .await;
}

fn build_recently_completed(meta: &ReceiveSessionMeta) -> RecentlyCompletedSession {
    let completed_files = meta
        .completed_files
        .iter()
        .map(|(&idx, &hash)| {
            let size = meta.files_map.get(&idx).map(|e| e.size).unwrap_or(0);
            (idx, (size, hash))
        })
        .collect();
    RecentlyCompletedSession {
        peer_pubkey: meta.peer_pubkey,
        resume_token_hash: meta.resume_token_hash,
        completed_files,
        completed_at: Instant::now(),
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_file_end(
    ctx: &ReceiverSessionCtx,
    active: &mut ActiveReceiveFile,
    ctrl_rx: &mut watch::Receiver<ControlState>,
    hb_ticker: &mut tokio::time::Interval,
    write_half: &mut TlsWriteHalf,
    reader_handle: &tokio::task::JoinHandle<()>,
    progress: &mut ProgressTracker,
    completed_bytes: &mut u64,
    last_session_save: &mut Instant,
    files_since_save: &mut usize,
    file_index: u32,
    blake3_hash: [u8; 32],
) -> bool {
    match active {
        ActiveReceiveFile::AlreadyCompleted { .. } => {
            let ActiveReceiveFile::AlreadyCompleted {
                entry,
                verified_hash,
            } = std::mem::replace(active, ActiveReceiveFile::None)
            else {
                unreachable!()
            };

            if entry.index != file_index || !constant_time_eq(&verified_hash, &blake3_hash) {
                let msg = format!(
                    "BLAKE3 hash mismatch on resumed file '{}'",
                    entry.relative_path
                );
                fail_receiver_session(
                    ctx,
                    write_half,
                    reader_handle,
                    active,
                    progress,
                    &entry.relative_path,
                    file_index,
                    *completed_bytes,
                    msg,
                )
                .await;
                return false;
            }

            let verify_ok_err =
                write_frame_timeout(write_half, &Frame::VerifyOk { file_index })
                    .await
                    .is_err();

            let (all_done, should_emit_completed, maybe_recent) = {
                let mut meta = ctx.meta_arc.lock().await;
                meta.last_activity = Instant::now();
                let done = meta.completed_files.len() >= meta.files_order.len();
                let emit = done && !meta.completion_emitted;
                if emit {
                    meta.completion_emitted = true;
                }
                let recent = done.then(|| build_recently_completed(&meta));
                (done, emit, recent)
            };

            if let Some(recently_completed) = maybe_recent {
                let _ = all_done;
                finish_completed_session(
                    ctx,
                    write_half,
                    reader_handle,
                    progress,
                    &entry.relative_path,
                    file_index,
                    should_emit_completed,
                    recently_completed,
                )
                .await;
                return false;
            }

            if verify_ok_err {
                disconnect_receiver_session(
                    ctx,
                    write_half,
                    reader_handle,
                    ctrl_rx,
                    ActiveReceiveFile::None,
                    progress,
                    *completed_bytes,
                )
                .await;
                return false;
            }

            true
        }
        ActiveReceiveFile::Writing {
            entry,
            part_path,
            file,
            offset,
            ..
        } => {
            if entry.index != file_index || *offset != entry.size {
                let fname = entry.relative_path.clone();
                let msg = format!(
                    "Incomplete file '{}': received {} of {} bytes",
                    fname, *offset, entry.size
                );
                fail_receiver_session(
                    ctx,
                    write_half,
                    reader_handle,
                    active,
                    progress,
                    &fname,
                    file_index,
                    *completed_bytes,
                    msg,
                )
                .await;
                return false;
            }

            if let Err(e) = file.flush().await {
                let fname = entry.relative_path.clone();
                let msg = format!("Failed to flush '{}': {e}", part_path.display());
                fail_receiver_session(
                    ctx,
                    write_half,
                    reader_handle,
                    active,
                    progress,
                    &fname,
                    file_index,
                    *completed_bytes,
                    msg,
                )
                .await;
                return false;
            }

            if entry.size >= LARGE_SYNC_THRESHOLD_BYTES {
                let sync_res = {
                    let sync_fut = file.sync_data();
                    tokio::pin!(sync_fut);
                    loop {
                        tokio::select! {
                            res = &mut sync_fut => break res,
                            _ = hb_ticker.tick() => {
                                let _ = write_frame_timeout(
                                    write_half,
                                    &Frame::Heartbeat {
                                        session_id: ctx.session_id.clone(),
                                    },
                                )
                                .await;
                            }
                        }
                    }
                };
                if let Err(e) = sync_res {
                    let fname = entry.relative_path.clone();
                    let msg = format!("Failed to sync '{}': {e}", part_path.display());
                    fail_receiver_session(
                        ctx,
                        write_half,
                        reader_handle,
                        active,
                        progress,
                        &fname,
                        file_index,
                        *completed_bytes,
                        msg,
                    )
                    .await;
                    return false;
                }
            }

            let ActiveReceiveFile::Writing {
                entry,
                final_path,
                part_path,
                file,
                acc,
                ..
            } = std::mem::replace(active, ActiveReceiveFile::None)
            else {
                unreachable!()
            };
            drop(file);

            let computed: [u8; 32] = acc.finalize_root(entry.size);
            if !constant_time_eq(&computed, &blake3_hash) {
                remove_file_with_retry(&part_path).await;
                let msg = format!("BLAKE3 checksum mismatch for '{}'", entry.relative_path);
                fail_receiver_session(
                    ctx,
                    write_half,
                    reader_handle,
                    active,
                    progress,
                    &entry.relative_path,
                    file_index,
                    *completed_bytes,
                    msg,
                )
                .await;
                return false;
            }

            if let Err(msg) = {
                let base = ctx.save_dir.clone();
                let tgt = final_path.clone();
                tokio::task::spawn_blocking(move || verify_no_symlink_under(&base, &tgt))
                    .await
                    .unwrap_or_else(|e| Err(format!("Symlink check panicked: {e}")))
            } {
                remove_file_with_retry(&part_path).await;
                fail_receiver_session(
                    ctx,
                    write_half,
                    reader_handle,
                    active,
                    progress,
                    &entry.relative_path,
                    file_index,
                    *completed_bytes,
                    msg,
                )
                .await;
                return false;
            }

            if let Err(msg) = finalize_file_non_overwrite_with_retry(&part_path, &final_path).await
            {
                // Preserve the BLAKE3-verified .part file in .ft-tmp on finalization failure (`AUD-014`).
                let preserved_msg = format!(
                    "{msg} (verified staging file preserved at '{}')",
                    part_path.display()
                );
                {
                    let mut meta = ctx.meta_arc.lock().await;
                    meta.active_part_path = None;
                }
                fail_receiver_session(
                    ctx,
                    write_half,
                    reader_handle,
                    active,
                    progress,
                    &entry.relative_path,
                    file_index,
                    *completed_bytes,
                    preserved_msg,
                )
                .await;
                return false;
            }

            let (all_done, should_emit_completed, maybe_recent, should_persist) = {
                let mut meta = ctx.meta_arc.lock().await;
                meta.completed_files.insert(file_index, computed);
                meta.file_block_hashes.remove(&file_index);
                meta.completed_bytes = meta.completed_bytes.saturating_add(entry.size);
                meta.active_part_path = None;
                meta.last_activity = Instant::now();
                *completed_bytes = meta.completed_bytes;
                let done = meta.completed_files.len() >= meta.files_order.len();
                let emit = done && !meta.completion_emitted;
                if emit {
                    meta.completion_emitted = true;
                }
                let recent = done.then(|| build_recently_completed(&meta));
                (done, emit, recent, meta.should_persist())
            };

            if !all_done {
                *files_since_save += 1;
                if should_persist
                    && (entry.size >= METADATA_SAVE_MIN_FILE_BYTES
                        || last_session_save.elapsed() >= SESSION_SAVE_COALESCE_INTERVAL
                        || *files_since_save >= SESSION_SAVE_COALESCE_FILES)
                    && persist_session_snapshot(
                        &ctx.manager,
                        &ctx.meta_arc,
                        &ctx.sink,
                        &ctx.session_id,
                    )
                    .await
                {
                    *last_session_save = Instant::now();
                    *files_since_save = 0;
                }
            }

            let verify_ok_err =
                write_frame_timeout(write_half, &Frame::VerifyOk { file_index })
                    .await
                    .is_err();

            if let Some(recently_completed) = maybe_recent {
                finish_completed_session(
                    ctx,
                    write_half,
                    reader_handle,
                    progress,
                    &entry.relative_path,
                    file_index,
                    should_emit_completed,
                    recently_completed,
                )
                .await;
                return false;
            }

            if verify_ok_err {
                disconnect_receiver_session(
                    ctx,
                    write_half,
                    reader_handle,
                    ctrl_rx,
                    ActiveReceiveFile::None,
                    progress,
                    *completed_bytes,
                )
                .await;
                return false;
            }

            progress.maybe_emit(
                &ctx.sink,
                &entry.relative_path,
                file_index,
                *completed_bytes,
                TransferStatus::Transferring,
            );
            true
        }
        ActiveReceiveFile::None => {
            let msg = "Received FileEnd without active FileStart".to_string();
            fail_receiver_session(
                ctx,
                write_half,
                reader_handle,
                active,
                progress,
                "",
                file_index,
                *completed_bytes,
                msg,
            )
            .await;
            false
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_receiver_session(
    manager: Arc<TransferManager>,
    meta_arc: Arc<Mutex<ReceiveSessionMeta>>,
    _session_guard: OwnedMutexGuard<()>,
    my_gen: u64,
    mut gen_rx: watch::Receiver<u64>,
    mut write_half: TlsWriteHalf,
    mut frame_rx: mpsc::Receiver<Result<Frame, ProtocolError>>,
    reader_handle: tokio::task::JoinHandle<()>,
    mut ctrl_rx: watch::Receiver<ControlState>,
    chunk_pool: ChunkBufferPool,
    mut active: ActiveReceiveFile,
) {
    let (
        session_id,
        sender_name,
        save_dir,
        files_map,
        total_files,
        total_bytes,
        mut completed_bytes,
        sink,
    ) = {
        let meta = meta_arc.lock().await;
        (
            meta.session_id.clone(),
            meta.sender_name.clone(),
            meta.save_dir.clone(),
            Arc::clone(&meta.files_map),
            meta.files_order.len() as u32,
            meta.total_bytes,
            meta.completed_bytes,
            Arc::clone(&meta.sink),
        )
    };

    let ctx = ReceiverSessionCtx {
        manager,
        meta_arc,
        session_id,
        sender_name,
        save_dir,
        files_map,
        total_files,
        total_bytes,
        sink,
        chunk_pool,
    };

    let mut progress = ProgressTracker::new(
        &ctx.session_id,
        "receive",
        &ctx.sender_name,
        ctx.total_files,
        ctx.total_bytes,
    );

    if *ctrl_rx.borrow_and_update() == ControlState::Cancelled
        || ctx.manager.is_session_cancelled(&ctx.session_id).await
    {
        cancel_receiver_session(
            &ctx,
            &mut write_half,
            &reader_handle,
            active,
            &mut progress,
            completed_bytes,
            true,
            "Cancelled by receiver",
        )
        .await;
        return;
    }

    let mut remote_paused = false;
    let mut created_dirs: HashSet<PathBuf> = HashSet::new();
    let mut staging_dir_ready = false;
    let mut last_session_save = Instant::now();
    let mut files_since_save: usize = 0;

    if *ctrl_rx.borrow_and_update() == ControlState::Paused {
        let (fname, fidx, foff) = resolve_file_info(&active, &ctx.meta_arc).await;
        if write_frame_timeout(
            &mut write_half,
            &Frame::Pause {
                session_id: ctx.session_id.clone(),
            },
        )
        .await
        .is_err()
        {
            disconnect_receiver_session(
                &ctx,
                &mut write_half,
                &reader_handle,
                &mut ctrl_rx,
                active,
                &mut progress,
                completed_bytes,
            )
            .await;
            return;
        }
        progress.emit_forced_with_pause(
            &ctx.sink,
            &fname,
            fidx,
            completed_bytes.saturating_add(foff),
            TransferStatus::Paused,
            Some("local"),
        );
    } else if !matches!(active, ActiveReceiveFile::None) {
        let (fname, fidx, foff) = active.current_file_info_owned();
        progress.emit_forced(
            &ctx.sink,
            &fname,
            fidx,
            completed_bytes.saturating_add(foff),
            TransferStatus::Transferring,
        );
    }

    let idle_timer = tokio::time::sleep(IDLE_READ_TIMEOUT);
    tokio::pin!(idle_timer);
    let mut hb_ticker = tokio::time::interval(HEARTBEAT_INTERVAL);
    hb_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        if *gen_rx.borrow_and_update() != my_gen {
            active.flush_and_drop().await;
            reader_handle.abort();
            return;
        }

        if *ctrl_rx.borrow_and_update() == ControlState::Cancelled
            || ctx.manager.is_session_cancelled(&ctx.session_id).await
        {
            cancel_receiver_session(
                &ctx,
                &mut write_half,
                &reader_handle,
                active,
                &mut progress,
                completed_bytes,
                true,
                "Cancelled by receiver",
            )
            .await;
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
                    cancel_receiver_session(
                        &ctx,
                        &mut write_half,
                        &reader_handle,
                        active,
                        &mut progress,
                        completed_bytes,
                        false,
                        "Control channel closed",
                    )
                    .await;
                    return;
                }
                let state = *ctrl_rx.borrow_and_update();
                match state {
                    ControlState::Paused => {
                        let (fname, fidx, foff) = resolve_file_info(&active, &ctx.meta_arc).await;
                        if write_frame_timeout(&mut write_half, &Frame::Pause {
                            session_id: ctx.session_id.clone(),
                        }).await.is_err() {
                            disconnect_receiver_session(
                                &ctx,
                                &mut write_half,
                                &reader_handle,
                                &mut ctrl_rx,
                                active,
                                &mut progress,
                                completed_bytes,
                            )
                            .await;
                            return;
                        }
                        progress.reset_speed_window();
                        progress.emit_forced_with_pause(
                            &ctx.sink,
                            &fname,
                            fidx,
                            completed_bytes.saturating_add(foff),
                            TransferStatus::Paused,
                            Some("local"),
                        );
                    }
                    ControlState::Running => {
                        let (fname, fidx, foff) = resolve_file_info(&active, &ctx.meta_arc).await;
                        if write_frame_timeout(&mut write_half, &Frame::Unpause {
                            session_id: ctx.session_id.clone(),
                        }).await.is_err() {
                            disconnect_receiver_session(
                                &ctx,
                                &mut write_half,
                                &reader_handle,
                                &mut ctrl_rx,
                                active,
                                &mut progress,
                                completed_bytes,
                            )
                            .await;
                            return;
                        }
                        progress.reset_speed_window();
                        if remote_paused {
                            progress.emit_forced_with_pause(
                                &ctx.sink,
                                &fname,
                                fidx,
                                completed_bytes.saturating_add(foff),
                                TransferStatus::Paused,
                                Some("remote"),
                            );
                        } else {
                            progress.emit_forced(
                                &ctx.sink,
                                &fname,
                                fidx,
                                completed_bytes.saturating_add(foff),
                                TransferStatus::Transferring,
                            );
                        }
                    }
                    ControlState::Cancelled => {
                        cancel_receiver_session(
                            &ctx,
                            &mut write_half,
                            &reader_handle,
                            active,
                            &mut progress,
                            completed_bytes,
                            true,
                            "Cancelled by receiver",
                        )
                        .await;
                        return;
                    }
                }
            }
            _ = hb_ticker.tick(), if *ctrl_rx.borrow() == ControlState::Paused || remote_paused => {
                if write_frame_timeout(&mut write_half, &Frame::Heartbeat {
                    session_id: ctx.session_id.clone(),
                }).await.is_err() {
                    disconnect_receiver_session(
                        &ctx,
                        &mut write_half,
                        &reader_handle,
                        &mut ctrl_rx,
                        active,
                        &mut progress,
                        completed_bytes,
                    )
                    .await;
                    return;
                }
            }
            _ = &mut idle_timer => {
                disconnect_receiver_session(
                    &ctx,
                    &mut write_half,
                    &reader_handle,
                    &mut ctrl_rx,
                    active,
                    &mut progress,
                    completed_bytes,
                )
                .await;
                return;
            }
            maybe_frame = frame_rx.recv() => {
                let should_reset_idle = match &maybe_frame {
                    Some(Ok(Frame::Heartbeat { .. })) => {
                        *ctrl_rx.borrow() == ControlState::Paused || remote_paused
                    }
                    Some(Ok(_)) => true,
                    Some(Err(_)) | None => false,
                };
                if should_reset_idle {
                    idle_timer
                        .as_mut()
                        .reset(tokio::time::Instant::now() + IDLE_READ_TIMEOUT);
                }

                match maybe_frame {
                    Some(Ok(Frame::FileStart { file_index, relative_path, total_size })) => {
                        if !handle_file_start(
                            &ctx,
                            &mut staging_dir_ready,
                            &mut created_dirs,
                            &mut active,
                            &ctrl_rx,
                            remote_paused,
                            &mut write_half,
                            &reader_handle,
                            &mut progress,
                            completed_bytes,
                            file_index,
                            relative_path,
                            total_size,
                        )
                        .await
                        {
                            return;
                        }
                    }
                    Some(Ok(Frame::Chunk { offset, payload })) => {
                        if !handle_chunk(
                            &ctx,
                            &mut active,
                            &ctrl_rx,
                            &mut remote_paused,
                            &mut write_half,
                            &reader_handle,
                            &mut progress,
                            completed_bytes,
                            &mut last_session_save,
                            &mut files_since_save,
                            offset,
                            payload,
                        )
                        .await
                        {
                            return;
                        }
                    }
                    Some(Ok(Frame::FileEnd { file_index, blake3_hash })) => {
                        if !handle_file_end(
                            &ctx,
                            &mut active,
                            &mut ctrl_rx,
                            &mut hb_ticker,
                            &mut write_half,
                            &reader_handle,
                            &mut progress,
                            &mut completed_bytes,
                            &mut last_session_save,
                            &mut files_since_save,
                            file_index,
                            blake3_hash,
                        )
                        .await
                        {
                            return;
                        }
                    }
                    Some(Ok(Frame::Pause { session_id: sid })) if sid == ctx.session_id => {
                        remote_paused = true;
                        progress.reset_speed_window();
                        let (fname, fidx, foff) = resolve_file_info(&active, &ctx.meta_arc).await;
                        progress.emit_forced_with_pause(
                            &ctx.sink,
                            &fname,
                            fidx,
                            completed_bytes.saturating_add(foff),
                            TransferStatus::Paused,
                            Some("remote"),
                        );
                    }
                    Some(Ok(Frame::Unpause { session_id: sid })) if sid == ctx.session_id => {
                        remote_paused = false;
                        progress.reset_speed_window();
                        let (fname, fidx, foff) = resolve_file_info(&active, &ctx.meta_arc).await;
                        if *ctrl_rx.borrow() == ControlState::Running {
                            progress.emit_forced(
                                &ctx.sink,
                                &fname,
                                fidx,
                                completed_bytes.saturating_add(foff),
                                TransferStatus::Transferring,
                            );
                        }
                    }
                    Some(Ok(Frame::Heartbeat { .. })) => {}
                    Some(Ok(Frame::Cancel { session_id: sid, .. })) if sid == ctx.session_id => {
                        cancel_receiver_session(
                            &ctx,
                            &mut write_half,
                            &reader_handle,
                            active,
                            &mut progress,
                            completed_bytes,
                            false,
                            "Cancelled by sender",
                        )
                        .await;
                        return;
                    }
                    Some(Ok(_)) => {}
                    Some(Err(ProtocolError::Io(_))) | None => {
                        disconnect_receiver_session(
                            &ctx,
                            &mut write_half,
                            &reader_handle,
                            &mut ctrl_rx,
                            active,
                            &mut progress,
                            completed_bytes,
                        )
                        .await;
                        return;
                    }
                    Some(Err(proto_err)) => {
                        let (fname, fidx, _) = resolve_file_info(&active, &ctx.meta_arc).await;
                        fail_receiver_session(
                            &ctx,
                            &mut write_half,
                            &reader_handle,
                            &mut active,
                            &mut progress,
                            &fname,
                            fidx,
                            completed_bytes,
                            format!("Protocol error from sender: {proto_err}"),
                        )
                        .await;
                        return;
                    }
                }
            }
        }
    }
}
