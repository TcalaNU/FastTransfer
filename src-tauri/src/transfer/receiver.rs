//! Receiver session validation, staging isolation, atomic non-overwrite finalization, and O(1) resume.
//!
//! FastTransfer v3 — by TcalaNU (https://github.com/TcalaNU)

use std::collections::{HashMap, HashSet};
use std::io::SeekFrom;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::fs::File;
use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch, Mutex, OwnedMutexGuard};
use tokio_rustls::TlsStream;
use uuid::Uuid;

use crate::crypto::{
    constant_time_eq, extract_ed25519_pubkey_from_cert, hex_to_bytes, random_token_hex,
};
use crate::protocol::{
    clamp_chunk_size, read_frame_bounded, sanitize_display_name, sanitize_relative_path,
    FileManifestEntry, Frame, OfferPayload, ProtocolError, BLOCK_SIZE, MAX_CHUNK_SIZE,
    MAX_CONTROL_FRAME_PAYLOAD,
};

use super::fs_ops::{
    ensure_staging_dir, finalize_file_non_overwrite_with_retry, hash_single_block_sync,
    open_part_file_existing, open_part_file_new, remove_file_with_retry, staging_part_path,
    to_long_path, verify_no_symlink_under, BlockDigestAccumulator,
};
use super::{
    now_unix_secs, spawn_frame_reader, write_frame_timeout, ControlState,
    IncomingTransferRequestEvent, PendingOfferSlot, ProgressTracker, ReceiveSessionMeta,
    TlsWriteHalf, TransferCompletedEvent, TransferDirection, TransferErrorEvent, TransferEventSink,
    TransferManager, TransferStatus, COMPLETED_SESSION_RETAIN_SECS, HANDSHAKE_TIMEOUT,
    HEARTBEAT_INTERVAL, IDLE_READ_TIMEOUT, LARGE_SYNC_THRESHOLD_BYTES, MAX_OFFER_FILES,
    MAX_PENDING_OFFERS, MAX_PENDING_PER_IP, MAX_RECEIVE_SESSIONS, METADATA_SAVE_MIN_FILE_BYTES,
    PENDING_OFFER_TIMEOUT, PREEMPT_MIN_INTERVAL,
};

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
    manager: &TransferManager,
    write_half: &mut TlsWriteHalf,
    reader_handle: &tokio::task::JoinHandle<()>,
    active: ActiveReceiveFile,
    progress: &mut ProgressTracker,
    sink: &Arc<dyn TransferEventSink>,
    session_id: &str,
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
    active.drop_and_delete_part().await;
    reader_handle.abort();
    progress.emit_forced(sink, fname, file_index, completed_bytes, TransferStatus::Error);
    sink.on_error(TransferErrorEvent {
        session_id: session_id.to_string(),
        direction: "receive".to_string(),
        message: msg,
        is_rejection: false,
    });
    manager.cleanup_receive_session(session_id).await;
}

pub(super) async fn handle_incoming_connection(
    manager: Arc<TransferManager>,
    stream: TcpStream,
    peer_addr: SocketAddr,
    ingress_permit: tokio::sync::OwnedSemaphorePermit,
    sink: Arc<dyn TransferEventSink>,
) {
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
            let Ok(_offer_permit) = Arc::clone(&manager.offer_semaphore).try_acquire_owned()
            else {
                reject_tls_stream(
                    &mut tls_stream,
                    offer.session_id,
                    "Receiver busy with maximum concurrent offers",
                    true,
                )
                .await;
                return;
            };
            handle_offer_connection(manager, tls_stream, peer_addr, peer_pubkey, offer, sink).await;
        }
        Frame::ResumeReq {
            session_id,
            file_index,
            resume_token,
        } => {
            let Ok(_resume_permit) = Arc::clone(&manager.resume_semaphore).try_acquire_owned()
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
                peer_addr,
                peer_pubkey,
                session_id,
                file_index,
                resume_token,
                sink,
            )
            .await;
        }
        _ => {}
    }
}

async fn handle_offer_connection(
    manager: Arc<TransferManager>,
    mut stream: TlsStream<TcpStream>,
    peer_addr: SocketAddr,
    peer_pubkey: [u8; 32],
    offer: OfferPayload,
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

    if (offer.files.is_empty() && offer.empty_dirs.is_empty())
        || offer.files.len() > MAX_OFFER_FILES
        || offer.empty_dirs.len() > MAX_OFFER_FILES
    {
        reject_tls_stream(
            &mut stream,
            offer.session_id,
            "Offer file count out of allowed range",
            false,
        )
        .await;
        return;
    }

    for dir_rel in &offer.empty_dirs {
        if let Err(e) = sanitize_relative_path(dir_rel) {
            reject_tls_stream(
                &mut stream,
                offer.session_id,
                format!("Rejected unsafe folder path: {e}"),
                false,
            )
            .await;
            return;
        }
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
        if let Err(e) = sanitize_relative_path(&f.relative_path) {
            reject_tls_stream(
                &mut stream,
                offer.session_id,
                format!("Rejected unsafe path: {e}"),
                false,
            )
            .await;
            return;
        }
        let rel_lower = f.relative_path.replace('\\', "/").to_ascii_lowercase();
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
        let mut prefix = String::new();
        let parts: Vec<&str> = rel_lower.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() > 1 {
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
            sender_ip: sender_ip.clone(),
            file_count: offer.files.len(),
            total_bytes: offer.total_bytes,
            files: offer.files.clone(),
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

        // Pre-accept loop reads strictly control-sized frames directly (zero pre-accept buffering: `AUD-038`).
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
            }
            Ok::<(), String>(())
        })
        .await
        .unwrap_or_else(|e| Err(format!("Folder task panicked: {e}")));

        if let Err(e) = dir_create_res {
            let _ = write_frame_timeout(
                &mut write_half,
                &Frame::VerifyErr {
                    file_index: 0,
                    message: e.clone(),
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

    if offer.files.is_empty() {
        let _ = write_half.shutdown().await;
        manager
            .cleanup_control(&offer.session_id, TransferDirection::Receive)
            .await;
        sink.on_completed(TransferCompletedEvent {
            session_id: offer.session_id,
            direction: "receive".to_string(),
            peer_name: offer.sender_name,
            file_count: 0,
            total_bytes: 0,
            save_dir: Some(save_dir.to_string_lossy().to_string()),
        });
        return;
    }

    let (frame_rx, reader_handle) =
        spawn_frame_reader(read_half, 32, negotiated_chunk_size, false);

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
        peer_ip: sender_ip,
        sender_name: offer.sender_name,
        resume_token_hash,
        save_dir,
        negotiated_chunk_size,
        files_order: offer.files,
        files_map,
        total_bytes: offer.total_bytes,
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
    };
    if receive_meta.has_large_file() {
        let _ = manager.session_store.save(&receive_meta.to_stored_session());
    }
    let meta_arc = Arc::new(Mutex::new(receive_meta));

    let inserted = {
        use std::collections::hash_map::Entry;
        let mut sessions = manager.receive_sessions.write().await;
        if let Entry::Vacant(v) = sessions.entry(offer.session_id.clone()) {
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

#[allow(clippy::too_many_arguments)]
async fn handle_resume_connection(
    manager: Arc<TransferManager>,
    mut stream: TlsStream<TcpStream>,
    peer_addr: SocketAddr,
    peer_pubkey: [u8; 32],
    session_id: String,
    file_index: u32,
    resume_token: String,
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

    let meta_arc = {
        let sessions = manager.receive_sessions.read().await;
        sessions.get(&session_id).cloned()
    };

    let meta_arc = match meta_arc {
        Some(m) => m,
        None => {
            let store = Arc::clone(&manager.session_store);
            let sid = session_id.clone();
            let loaded = tokio::task::spawn_blocking(move || store.load(&sid))
                .await
                .ok()
                .and_then(|r| r.ok())
                .flatten();

            match loaded {
                Some(stored) => {
                    let Ok(stored_pk) = hex_to_bytes::<32>(&stored.peer_pubkey_hex) else {
                        reject_tls_stream(&mut stream, session_id, "Corrupt stored peer key", false)
                            .await;
                        return;
                    };
                    let Ok(stored_tok_hash) = hex_to_bytes::<32>(&stored.resume_token_hash_hex)
                    else {
                        reject_tls_stream(
                            &mut stream,
                            session_id,
                            "Corrupt stored resume token",
                            false,
                        )
                        .await;
                        return;
                    };

                    let files_map: Arc<HashMap<u32, FileManifestEntry>> = Arc::new(
                        stored
                            .files
                            .iter()
                            .map(|f| (f.index, f.clone()))
                            .collect(),
                    );
                    let (gen_tx, _) = watch::channel(0u64);
                    let total_bytes: u64 = stored
                        .files
                        .iter()
                        .fold(0u64, |acc, f| acc.saturating_add(f.size));
                    let recovered = Arc::new(Mutex::new(ReceiveSessionMeta {
                        session_id: stored.session_id,
                        peer_pubkey: stored_pk,
                        peer_ip: stored.peer_ip,
                        sender_name: stored.sender_name,
                        resume_token_hash: stored_tok_hash,
                        save_dir: stored.save_dir,
                        negotiated_chunk_size: clamp_chunk_size(stored.negotiated_chunk_size),
                        files_order: stored.files,
                        files_map,
                        total_bytes,
                        completed_files: stored.completed_files,
                        completed_bytes: stored.completed_bytes,
                        file_block_hashes: stored.file_block_hashes,
                        active_part_path: None,
                        last_preempt_at: None,
                        session_lock: Arc::new(Mutex::new(())),
                        gen_tx,
                        sink: Arc::clone(&sink),
                        created_at_unix: stored.created_at_unix,
                        last_activity: Instant::now(),
                        completion_emitted: false,
                    }));
                    let mut sessions = manager.receive_sessions.write().await;
                    sessions
                        .entry(session_id.clone())
                        .or_insert_with(|| Arc::clone(&recovered))
                        .clone()
                }
                None => {
                    reject_tls_stream(
                        &mut stream,
                        session_id,
                        "Transfer session not found on receiver",
                        false,
                    )
                    .await;
                    return;
                }
            }
        }
    };

    let ctrl_rx = manager
        .subscribe_control(&session_id, TransferDirection::Receive)
        .await;
    if *ctrl_rx.borrow() == ControlState::Cancelled {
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
    let meta_res = {
        let mut meta = meta_arc.lock().await;
        if !constant_time_eq(&peer_pubkey, &meta.peer_pubkey)
            || !constant_time_eq(&token_hash, &meta.resume_token_hash)
        {
            Err(("Resume authentication failed".to_string(), false))
        } else if let Some(entry) = meta.files_map.get(&file_index).cloned() {
            if meta
                .last_preempt_at
                .is_some_and(|last| last.elapsed() < PREEMPT_MIN_INTERVAL)
            {
                Err((
                    "Resume preemption rate limited; retry shortly".to_string(),
                    true,
                ))
            } else {
                meta.last_preempt_at = Some(Instant::now());
                meta.last_activity = Instant::now();
                meta.peer_ip = peer_addr.ip().to_string();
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
        } else {
            Err((format!("Unknown file_index {file_index} for resume"), false))
        }
    };
    let (my_gen, gen_rx, session_lock, save_dir, negotiated_chunk_size, entry) = match meta_res {
        Ok(vals) => vals,
        Err((reason, retryable)) => {
            reject_tls_stream(&mut stream, session_id, reason, retryable).await;
            return;
        }
    };

    let session_guard = session_lock.lock_owned().await;

    if manager.is_session_cancelled(&session_id).await
        || *ctrl_rx.borrow() == ControlState::Cancelled
    {
        return;
    }
    let (already_done_hash, stored_blocks) = {
        let meta = meta_arc.lock().await;
        if *meta.gen_tx.borrow() != my_gen {
            return;
        }
        (
            meta.completed_files.get(&file_index).copied(),
            meta.file_block_hashes
                .get(&file_index)
                .cloned()
                .unwrap_or_default(),
        )
    };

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
        if let Err(e) = {
            let base = save_dir.clone();
            let tgt = final_path.clone();
            tokio::task::spawn_blocking(move || verify_no_symlink_under(&base, &tgt))
                .await
                .unwrap_or_else(|e| Err(format!("Symlink check failed: {e}")))
        } {
            reject_tls_stream(&mut stream, session_id, e, false).await;
            return;
        }
        let part_path = staging_part_path(&save_dir, &session_id, file_index);

        let part_exists = match tokio::fs::try_exists(to_long_path(&part_path)).await {
            Ok(b) => b,
            Err(e) => {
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
                    return;
                }
                _ => {
                    valid_blocks = 0;
                    verified_tail_hash = None;
                }
            }
        }

        let offset = (valid_blocks as u64) * (BLOCK_SIZE as u64);
        if let Err(e) = part_file.set_len(offset).await {
            drop(part_file);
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
            meta.active_part_path = Some(part_path.clone());
            meta.file_block_hashes.insert(file_index, prefix_blocks);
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

    let (read_half, mut write_half) = tokio::io::split(stream);
    let (frame_rx, reader_handle) =
        spawn_frame_reader(read_half, 32, negotiated_chunk_size, false);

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
    mut write_half: TlsWriteHalf,
    mut frame_rx: mpsc::Receiver<Result<Frame, ProtocolError>>,
    reader_handle: tokio::task::JoinHandle<()>,
    mut ctrl_rx: watch::Receiver<ControlState>,
    mut active: ActiveReceiveFile,
) {
    let (session_id, sender_name, save_dir, files_map, total_files, total_bytes, mut completed_bytes, sink) = {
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

    let mut progress =
        ProgressTracker::new(&session_id, "receive", &sender_name, total_files, total_bytes);
    let mut remote_paused = false;
    let mut created_dirs: HashSet<PathBuf> = HashSet::new();

    if *ctrl_rx.borrow_and_update() == ControlState::Paused {
        let (fname, fidx, foff) = active.current_file_info_owned();
        if write_frame_timeout(
            &mut write_half,
            &Frame::Pause {
                session_id: session_id.clone(),
            },
        )
        .await
        .is_err()
        {
            if let Some((dfidx, blocks, _)) = active.flush_and_drop().await {
                let stored_snap = {
                    let mut meta = meta_arc.lock().await;
                    meta.file_block_hashes.insert(dfidx, blocks);
                    meta.has_large_file().then(|| meta.to_stored_session())
                };
                if let Some(s) = stored_snap {
                    let _ = manager.session_store.save(&s);
                }
            }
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
        progress.emit_forced_with_pause(
            &sink,
            &fname,
            fidx,
            completed_bytes.saturating_add(foff),
            TransferStatus::Paused,
            Some("local"),
        );
    } else if !matches!(active, ActiveReceiveFile::None) {
        let (fname, fidx, foff) = active.current_file_info_owned();
        progress.emit_forced(
            &sink,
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
                        if write_frame_timeout(&mut write_half, &Frame::Pause {
                            session_id: session_id.clone(),
                        }).await.is_err() {
                            if let Some((dfidx, blocks, _)) = active.flush_and_drop().await {
                                let stored_snap = {
                                    let mut meta = meta_arc.lock().await;
                                    meta.file_block_hashes.insert(dfidx, blocks);
                                    meta.has_large_file().then(|| meta.to_stored_session())
                                };
                                if let Some(s) = stored_snap {
                                    let _ = manager.session_store.save(&s);
                                }
                            }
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
                        progress.emit_forced_with_pause(
                            &sink,
                            &fname,
                            fidx,
                            completed_bytes.saturating_add(foff),
                            TransferStatus::Paused,
                            Some("local"),
                        );
                    }
                    ControlState::Running => {
                        let (fname, fidx, foff) = active.current_file_info_owned();
                        if write_frame_timeout(&mut write_half, &Frame::Unpause {
                            session_id: session_id.clone(),
                        }).await.is_err() {
                            if let Some((dfidx, blocks, _)) = active.flush_and_drop().await {
                                let stored_snap = {
                                    let mut meta = meta_arc.lock().await;
                                    meta.file_block_hashes.insert(dfidx, blocks);
                                    meta.has_large_file().then(|| meta.to_stored_session())
                                };
                                if let Some(s) = stored_snap {
                                    let _ = manager.session_store.save(&s);
                                }
                            }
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
                        if remote_paused {
                            progress.emit_forced_with_pause(
                                &sink,
                                &fname,
                                fidx,
                                completed_bytes.saturating_add(foff),
                                TransferStatus::Paused,
                                Some("remote"),
                            );
                        } else {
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
                        let _ = write_frame_timeout(&mut write_half, &Frame::Cancel {
                            session_id: session_id.clone(),
                            reason: "Cancelled by receiver".to_string(),
                        }).await;
                        let _ = write_half.shutdown().await;
                        let (fname, fidx, foff) = active.current_file_info_owned();
                        active.drop_and_delete_part().await;
                        {
                            let mut meta = meta_arc.lock().await;
                            meta.active_part_path = None;
                        }
                        manager.mark_session_cancelled(&session_id).await;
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
            _ = hb_ticker.tick(), if *ctrl_rx.borrow() == ControlState::Paused || remote_paused => {
                if write_frame_timeout(&mut write_half, &Frame::Heartbeat {
                    session_id: session_id.clone(),
                }).await.is_err() {
                    let (fname, fidx, foff) = active.current_file_info_owned();
                    if let Some((dfidx, blocks, _)) = active.flush_and_drop().await {
                        let stored_snap = {
                            let mut meta = meta_arc.lock().await;
                            meta.file_block_hashes.insert(dfidx, blocks);
                            meta.has_large_file().then(|| meta.to_stored_session())
                        };
                        if let Some(s) = stored_snap {
                            let _ = manager.session_store.save(&s);
                        }
                    }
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
            _ = &mut idle_timer => {
                let (fname, fidx, foff) = active.current_file_info_owned();
                if let Some((dfidx, blocks, _)) = active.flush_and_drop().await {
                    let stored_snap = {
                        let mut meta = meta_arc.lock().await;
                        meta.file_block_hashes.insert(dfidx, blocks);
                        meta.has_large_file().then(|| meta.to_stored_session())
                    };
                    if let Some(s) = stored_snap {
                        let _ = manager.session_store.save(&s);
                    }
                }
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
            maybe_frame = frame_rx.recv() => {
                idle_timer.as_mut().reset(tokio::time::Instant::now() + IDLE_READ_TIMEOUT);
                match maybe_frame {
                    Some(Ok(Frame::FileStart { file_index, relative_path, total_size })) => {
                        if matches!(active, ActiveReceiveFile::Writing { .. }) {
                            let msg = "Received FileStart before finishing active file".to_string();
                            fail_receiver_session(
                                &manager,
                                &mut write_half,
                                &reader_handle,
                                active,
                                &mut progress,
                                &sink,
                                &session_id,
                                &relative_path,
                                file_index,
                                completed_bytes,
                                msg,
                            )
                            .await;
                            return;
                        }

                        let entry = match files_map.get(&file_index).cloned() {
                            Some(e) if e.relative_path == relative_path && e.size == total_size => e,
                            Some(_) => {
                                let msg = format!(
                                    "FileStart metadata mismatch against approved manifest for index {file_index}"
                                );
                                fail_receiver_session(
                                    &manager,
                                    &mut write_half,
                                    &reader_handle,
                                    ActiveReceiveFile::None,
                                    &mut progress,
                                    &sink,
                                    &session_id,
                                    &relative_path,
                                    file_index,
                                    completed_bytes,
                                    msg,
                                )
                                .await;
                                return;
                            }
                            None => {
                                let msg = format!(
                                    "Rejected unapproved file index {file_index} ('{relative_path}')"
                                );
                                fail_receiver_session(
                                    &manager,
                                    &mut write_half,
                                    &reader_handle,
                                    ActiveReceiveFile::None,
                                    &mut progress,
                                    &sink,
                                    &session_id,
                                    &relative_path,
                                    file_index,
                                    completed_bytes,
                                    msg,
                                )
                                .await;
                                return;
                            }
                        };

                        let already_done = {
                            let meta = meta_arc.lock().await;
                            meta.completed_files.contains_key(&file_index)
                        };
                        if already_done {
                            let msg = format!("Duplicate FileStart for already-completed index {file_index}");
                            fail_receiver_session(
                                &manager,
                                &mut write_half,
                                &reader_handle,
                                ActiveReceiveFile::None,
                                &mut progress,
                                &sink,
                                &session_id,
                                &entry.relative_path,
                                file_index,
                                completed_bytes,
                                msg,
                            )
                            .await;
                            return;
                        }

                        let sanitized = match sanitize_relative_path(&entry.relative_path) {
                            Ok(p) => p,
                            Err(e) => {
                                let msg = format!("Unsafe relative path '{}': {e}", entry.relative_path);
                                fail_receiver_session(
                                    &manager,
                                    &mut write_half,
                                    &reader_handle,
                                    ActiveReceiveFile::None,
                                    &mut progress,
                                    &sink,
                                    &session_id,
                                    &entry.relative_path,
                                    file_index,
                                    completed_bytes,
                                    msg,
                                )
                                .await;
                                return;
                            }
                        };

                        let final_path = save_dir.join(&sanitized);
                        if let Some(parent) = final_path.parent() {
                            if !created_dirs.contains(parent) {
                                let base = save_dir.clone();
                                let par = parent.to_path_buf();
                                let dir_res = tokio::task::spawn_blocking(move || {
                                    verify_no_symlink_under(&base, &par)?;
                                    let par_long = to_long_path(&par);
                                    std::fs::create_dir_all(&par_long).map_err(|e| {
                                        format!("Failed to create folder '{}': {e}", par.display())
                                    })?;
                                    verify_no_symlink_under(&base, &par)
                                })
                                .await
                                .unwrap_or_else(|e| Err(format!("Dir creation task panicked: {e}")));

                                if let Err(msg) = dir_res {
                                    fail_receiver_session(
                                        &manager,
                                        &mut write_half,
                                        &reader_handle,
                                        ActiveReceiveFile::None,
                                        &mut progress,
                                        &sink,
                                        &session_id,
                                        &entry.relative_path,
                                        file_index,
                                        completed_bytes,
                                        msg,
                                    )
                                    .await;
                                    return;
                                }
                                created_dirs.insert(parent.to_path_buf());
                            }
                        }

                        if let Err(msg) = ensure_staging_dir(&save_dir).await {
                            fail_receiver_session(
                                &manager,
                                &mut write_half,
                                &reader_handle,
                                ActiveReceiveFile::None,
                                &mut progress,
                                &sink,
                                &session_id,
                                &entry.relative_path,
                                file_index,
                                completed_bytes,
                                msg,
                            )
                            .await;
                            return;
                        }

                        let part_path = staging_part_path(&save_dir, &session_id, file_index);
                        let part_file = match open_part_file_new(&part_path).await {
                            Ok(f) => f,
                            Err(e) => {
                                let msg = format!("Failed to create '{}': {e}", part_path.display());
                                fail_receiver_session(
                                    &manager,
                                    &mut write_half,
                                    &reader_handle,
                                    ActiveReceiveFile::None,
                                    &mut progress,
                                    &sink,
                                    &session_id,
                                    &entry.relative_path,
                                    file_index,
                                    completed_bytes,
                                    msg,
                                )
                                .await;
                                return;
                            }
                        };

                        let stored_snap = {
                            let mut meta = meta_arc.lock().await;
                            meta.active_part_path = Some(part_path.clone());
                            meta.last_activity = Instant::now();
                            meta.has_large_file().then(|| meta.to_stored_session())
                        };
                        if let Some(s) = stored_snap {
                            let _ = manager.session_store.save(&s);
                        }

                        if *ctrl_rx.borrow() == ControlState::Paused {
                            progress.emit_forced_with_pause(
                                &sink,
                                &entry.relative_path,
                                entry.index,
                                completed_bytes,
                                TransferStatus::Paused,
                                Some("local"),
                            );
                        } else if remote_paused {
                            progress.emit_forced_with_pause(
                                &sink,
                                &entry.relative_path,
                                entry.index,
                                completed_bytes,
                                TransferStatus::Paused,
                                Some("remote"),
                            );
                        } else {
                            progress.maybe_emit(
                                &sink,
                                &entry.relative_path,
                                entry.index,
                                completed_bytes,
                                TransferStatus::Transferring,
                            );
                        }

                        active = ActiveReceiveFile::Writing {
                            entry,
                            final_path,
                            part_path,
                            file: part_file,
                            acc: Box::new(BlockDigestAccumulator::new()),
                            offset: 0,
                        };
                    }
                    Some(Ok(Frame::Chunk { offset, payload })) => {
                        let mut new_block_checkpoint: Option<(u32, Vec<[u8; 32]>)> = None;
                        let chunk_err: Option<(String, u32, String)> = match &mut active {
                            ActiveReceiveFile::Writing {
                                entry,
                                file,
                                acc,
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
                                        let prev_blocks = acc.completed_count();
                                        acc.update(&payload);
                                        if entry.size >= METADATA_SAVE_MIN_FILE_BYTES
                                            && acc.completed_count() > prev_blocks
                                        {
                                            new_block_checkpoint =
                                                Some((entry.index, acc.completed_blocks_snapshot()));
                                        }
                                        *cur_offset = new_end;

                                        if *ctrl_rx.borrow() == ControlState::Running {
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

                        if let Some((fidx, blocks)) = new_block_checkpoint {
                            let stored_snap = {
                                let mut meta = meta_arc.lock().await;
                                meta.file_block_hashes.insert(fidx, blocks);
                                meta.last_activity = Instant::now();
                                meta.has_large_file().then(|| meta.to_stored_session())
                            };
                            if let Some(s) = stored_snap {
                                let _ = manager.session_store.save(&s);
                            }
                        }

                        if let Some((msg, fidx, fname)) = chunk_err {
                            fail_receiver_session(
                                &manager,
                                &mut write_half,
                                &reader_handle,
                                active,
                                &mut progress,
                                &sink,
                                &session_id,
                                &fname,
                                fidx,
                                completed_bytes,
                                msg,
                            )
                            .await;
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
                                    fail_receiver_session(
                                        &manager,
                                        &mut write_half,
                                        &reader_handle,
                                        ActiveReceiveFile::None,
                                        &mut progress,
                                        &sink,
                                        &session_id,
                                        &entry.relative_path,
                                        file_index,
                                        completed_bytes,
                                        msg,
                                    )
                                    .await;
                                    return;
                                }

                                if write_frame_timeout(&mut write_half, &Frame::VerifyOk { file_index }).await.is_err() {
                                    reader_handle.abort();
                                    progress.reset_speed_window();
                                    progress.emit_forced(&sink, &entry.relative_path, file_index, completed_bytes, TransferStatus::Reconnecting);
                                    return;
                                }

                                let (all_done, should_emit_completed) = {
                                    let mut meta = meta_arc.lock().await;
                                    meta.last_activity = Instant::now();
                                    let done = meta.completed_files.len() >= meta.files_order.len();
                                    let emit = done && !meta.completion_emitted;
                                    if emit {
                                        meta.completion_emitted = true;
                                    }
                                    (done, emit)
                                };
                                if all_done {
                                    let _ = write_half.shutdown().await;
                                    reader_handle.abort();
                                    if should_emit_completed {
                                        progress.emit_forced(&sink, &entry.relative_path, file_index, total_bytes, TransferStatus::Completed);
                                        sink.on_completed(TransferCompletedEvent {
                                            session_id: session_id.clone(),
                                            direction: "receive".to_string(),
                                            peer_name: sender_name.clone(),
                                            file_count: total_files as usize,
                                            total_bytes,
                                            save_dir: Some(save_dir.to_string_lossy().to_string()),
                                        });
                                    }
                                    let mgr_cleanup = Arc::clone(&manager);
                                    let sid_cleanup = session_id.clone();
                                    tokio::spawn(async move {
                                        tokio::time::sleep(Duration::from_secs(COMPLETED_SESSION_RETAIN_SECS)).await;
                                        mgr_cleanup.cleanup_receive_session(&sid_cleanup).await;
                                    });
                                    return;
                                }
                            }
                            ActiveReceiveFile::Writing {
                                entry,
                                final_path,
                                part_path,
                                mut file,
                                acc,
                                offset,
                            } => {
                                if entry.index != file_index || offset != entry.size {
                                    let msg = format!(
                                        "Incomplete file '{}': received {} of {} bytes",
                                        entry.relative_path, offset, entry.size
                                    );
                                    let dummy = ActiveReceiveFile::Writing {
                                        entry: entry.clone(),
                                        final_path,
                                        part_path,
                                        file,
                                        acc,
                                        offset,
                                    };
                                    fail_receiver_session(
                                        &manager,
                                        &mut write_half,
                                        &reader_handle,
                                        dummy,
                                        &mut progress,
                                        &sink,
                                        &session_id,
                                        &entry.relative_path,
                                        file_index,
                                        completed_bytes,
                                        msg,
                                    )
                                    .await;
                                    return;
                                }

                                if let Err(e) = file.flush().await {
                                    let msg = format!("Failed to flush '{}': {e}", part_path.display());
                                    let dummy = ActiveReceiveFile::Writing {
                                        entry: entry.clone(),
                                        final_path,
                                        part_path,
                                        file,
                                        acc,
                                        offset,
                                    };
                                    fail_receiver_session(
                                        &manager,
                                        &mut write_half,
                                        &reader_handle,
                                        dummy,
                                        &mut progress,
                                        &sink,
                                        &session_id,
                                        &entry.relative_path,
                                        file_index,
                                        completed_bytes,
                                        msg,
                                    )
                                    .await;
                                    return;
                                }

                                if entry.size >= LARGE_SYNC_THRESHOLD_BYTES {
                                    if let Err(e) = file.sync_data().await {
                                        let msg = format!("Failed to sync '{}': {e}", part_path.display());
                                        let dummy = ActiveReceiveFile::Writing {
                                            entry: entry.clone(),
                                            final_path,
                                            part_path,
                                            file,
                                            acc,
                                            offset,
                                        };
                                        fail_receiver_session(
                                            &manager,
                                            &mut write_half,
                                            &reader_handle,
                                            dummy,
                                            &mut progress,
                                            &sink,
                                            &session_id,
                                            &entry.relative_path,
                                            file_index,
                                            completed_bytes,
                                            msg,
                                        )
                                        .await;
                                        return;
                                    }
                                }

                                drop(file);

                                let computed: [u8; 32] = acc.finalize_root(entry.size);
                                if computed != blake3_hash {
                                    remove_file_with_retry(&part_path).await;
                                    let msg = format!(
                                        "BLAKE3 checksum mismatch for '{}'",
                                        entry.relative_path
                                    );
                                    fail_receiver_session(
                                        &manager,
                                        &mut write_half,
                                        &reader_handle,
                                        ActiveReceiveFile::None,
                                        &mut progress,
                                        &sink,
                                        &session_id,
                                        &entry.relative_path,
                                        file_index,
                                        completed_bytes,
                                        msg,
                                    )
                                    .await;
                                    return;
                                }

                                if let Err(msg) = {
                                    let base = save_dir.clone();
                                    let tgt = final_path.clone();
                                    tokio::task::spawn_blocking(move || verify_no_symlink_under(&base, &tgt))
                                        .await
                                        .unwrap_or_else(|e| Err(format!("Symlink check panicked: {e}")))
                                } {
                                    remove_file_with_retry(&part_path).await;
                                    fail_receiver_session(
                                        &manager,
                                        &mut write_half,
                                        &reader_handle,
                                        ActiveReceiveFile::None,
                                        &mut progress,
                                        &sink,
                                        &session_id,
                                        &entry.relative_path,
                                        file_index,
                                        completed_bytes,
                                        msg,
                                    )
                                    .await;
                                    return;
                                }

                                if let Err(msg) = finalize_file_non_overwrite_with_retry(&part_path, &final_path).await {
                                    remove_file_with_retry(&part_path).await;
                                    fail_receiver_session(
                                        &manager,
                                        &mut write_half,
                                        &reader_handle,
                                        ActiveReceiveFile::None,
                                        &mut progress,
                                        &sink,
                                        &session_id,
                                        &entry.relative_path,
                                        file_index,
                                        completed_bytes,
                                        msg,
                                    )
                                    .await;
                                    return;
                                }

                                let (all_done, should_emit_completed, stored_snap) = {
                                    let mut meta = meta_arc.lock().await;
                                    meta.completed_files.insert(file_index, computed);
                                    meta.file_block_hashes.remove(&file_index);
                                    meta.completed_bytes =
                                        meta.completed_bytes.saturating_add(entry.size);
                                    meta.active_part_path = None;
                                    meta.last_activity = Instant::now();
                                    completed_bytes = meta.completed_bytes;
                                    let done = meta.completed_files.len() >= meta.files_order.len();
                                    let emit = done && !meta.completion_emitted;
                                    if emit {
                                        meta.completion_emitted = true;
                                    }
                                    let snap = (!done && meta.has_large_file())
                                        .then(|| meta.to_stored_session());
                                    (done, emit, snap)
                                };
                                if let Some(s) = stored_snap {
                                    let _ = manager.session_store.save(&s);
                                }

                                let verify_ok_err = write_frame_timeout(&mut write_half, &Frame::VerifyOk { file_index }).await.is_err();
                                if all_done {
                                    let _ = write_half.shutdown().await;
                                    reader_handle.abort();
                                    if should_emit_completed {
                                        progress.emit_forced(&sink, &entry.relative_path, file_index, total_bytes, TransferStatus::Completed);
                                        sink.on_completed(TransferCompletedEvent {
                                            session_id: session_id.clone(),
                                            direction: "receive".to_string(),
                                            peer_name: sender_name.clone(),
                                            file_count: total_files as usize,
                                            total_bytes,
                                            save_dir: Some(save_dir.to_string_lossy().to_string()),
                                        });
                                    }
                                    let mgr_cleanup = Arc::clone(&manager);
                                    let sid_cleanup = session_id.clone();
                                    tokio::spawn(async move {
                                        tokio::time::sleep(Duration::from_secs(COMPLETED_SESSION_RETAIN_SECS)).await;
                                        mgr_cleanup.cleanup_receive_session(&sid_cleanup).await;
                                    });
                                    return;
                                } else if verify_ok_err {
                                    reader_handle.abort();
                                    progress.reset_speed_window();
                                    progress.emit_forced(&sink, &entry.relative_path, file_index, completed_bytes, TransferStatus::Reconnecting);
                                    return;
                                } else {
                                    progress.maybe_emit(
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
                                fail_receiver_session(
                                    &manager,
                                    &mut write_half,
                                    &reader_handle,
                                    ActiveReceiveFile::None,
                                    &mut progress,
                                    &sink,
                                    &session_id,
                                    "",
                                    file_index,
                                    completed_bytes,
                                    msg,
                                )
                                .await;
                                return;
                            }
                        }
                    }
                    Some(Ok(Frame::Pause { session_id: sid })) if sid == session_id => {
                        remote_paused = true;
                        progress.reset_speed_window();
                        let (fname, fidx, foff) = active.current_file_info_owned();
                        progress.emit_forced_with_pause(
                            &sink,
                            &fname,
                            fidx,
                            completed_bytes.saturating_add(foff),
                            TransferStatus::Paused,
                            Some("remote"),
                        );
                    }
                    Some(Ok(Frame::Unpause { session_id: sid })) if sid == session_id => {
                        remote_paused = false;
                        progress.reset_speed_window();
                        let (fname, fidx, foff) = active.current_file_info_owned();
                        if *ctrl_rx.borrow() == ControlState::Running {
                            progress.emit_forced(
                                &sink,
                                &fname,
                                fidx,
                                completed_bytes.saturating_add(foff),
                                TransferStatus::Transferring,
                            );
                        }
                    }
                    Some(Ok(Frame::Heartbeat { .. })) => {}
                    Some(Ok(Frame::Cancel { session_id: sid, .. })) if sid == session_id => {
                        let (fname, fidx, foff) = active.current_file_info_owned();
                        active.drop_and_delete_part().await;
                        {
                            let mut meta = meta_arc.lock().await;
                            meta.active_part_path = None;
                        }
                        manager.mark_session_cancelled(&session_id).await;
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
                    Some(Ok(_)) => {}
                    Some(Err(ProtocolError::Io(_))) | None => {
                        if *ctrl_rx.borrow_and_update() == ControlState::Cancelled {
                            let (fname, fidx, foff) = active.current_file_info_owned();
                            active.drop_and_delete_part().await;
                            {
                                let mut meta = meta_arc.lock().await;
                                meta.active_part_path = None;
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
                        let (fname, fidx, foff) = active.current_file_info_owned();
                        if let Some((dfidx, blocks, _)) = active.flush_and_drop().await {
                            let stored_snap = {
                                let mut meta = meta_arc.lock().await;
                                meta.file_block_hashes.insert(dfidx, blocks);
                                meta.last_activity = Instant::now();
                                meta.has_large_file().then(|| meta.to_stored_session())
                            };
                            if let Some(s) = stored_snap {
                                let _ = manager.session_store.save(&s);
                            }
                        }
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
                    Some(Err(proto_err)) => {
                        let (fname, fidx, _) = active.current_file_info_owned();
                        fail_receiver_session(
                            &manager,
                            &mut write_half,
                            &reader_handle,
                            active,
                            &mut progress,
                            &sink,
                            &session_id,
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
