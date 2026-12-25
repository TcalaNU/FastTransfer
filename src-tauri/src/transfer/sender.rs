//! Sender streaming engine, soft pause/unpause, and exponential backoff reconnect.
//!
//! FastTransfer v3 — by TcalaNU (https://github.com/TcalaNU)

use std::collections::HashMap;
use std::io::SeekFrom;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch, Notify, RwLock};

use crate::crypto::DeviceIdentity;
use crate::discovery::PeerEntry;
use crate::protocol::{
    clamp_chunk_size, write_chunk_slice, write_frame, FileManifestEntry, Frame, OfferPayload,
    ProtocolError, BLOCK_SIZE, CHUNK_SIZE, MAX_CHUNK_SIZE, PROTOCOL_VERSION,
};

use super::fs_ops::{connect_tuned_tls, BlockDigestAccumulator};
use super::{
    spawn_frame_reader, write_frame_timeout, ControlState, ProgressTracker, TlsWriteHalf,
    TransferCompletedEvent, TransferDirection, TransferErrorEvent, TransferEventSink,
    TransferManager, TransferStatus, CONNECT_TIMEOUT, DATA_WRITE_TIMEOUT, HANDSHAKE_TIMEOUT,
    HEARTBEAT_INTERVAL, IDLE_READ_TIMEOUT, PENDING_OFFER_TIMEOUT, RECONNECT_BACKOFF_SECS,
};

const VERIFY_ERR_DRAIN_WAIT: Duration = Duration::from_millis(150);

enum SendFileOutcome {
    Completed,
    Disconnected,
    Cancelled,
    FatalError(String),
}

enum DataWriteOutcome {
    Ok,
    Cancelled,
    Failed(String),
}

enum ControlFrameEffect {
    Continue,
    ResetVerifyDeadline,
    VerifyOk(u32),
    VerifyErr(String),
    Outcome(SendFileOutcome),
}

enum ResumePrep {
    AlreadyCompleted([u8; 32]),
    Stream {
        acc: Box<BlockDigestAccumulator>,
        offset: u64,
    },
}

enum ReconnectOutcome {
    Reconnected {
        write_half: TlsWriteHalf,
        frame_rx: mpsc::Receiver<Result<Frame, ProtocolError>>,
        reader_handle: tokio::task::JoinHandle<()>,
        resume_offset: u64,
        tail_block_hash: Option<[u8; 32]>,
    },
    Cancelled,
    FatalError(String),
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_sender_session(
    manager: Arc<TransferManager>,
    session_id: String,
    local_id: String,
    local_name: String,
    local_ip: String,
    peer_id: String,
    peers: Arc<RwLock<HashMap<String, PeerEntry>>>,
    mut target_addr: SocketAddr,
    expected_pubkey: [u8; 32],
    peer_name: String,
    files: Vec<(PathBuf, FileManifestEntry)>,
    empty_dirs: Vec<String>,
    total_bytes: u64,
    ctrl_tx: watch::Sender<ControlState>,
    mut ctrl_rx: watch::Receiver<ControlState>,
    resume_notify: Arc<Notify>,
    sink: Arc<dyn TransferEventSink>,
) {
    let _task_guard = manager.acquire_active_task();
    let total_files = files.len() as u32;
    let first_name: String = files
        .first()
        .map(|(_, e)| e.relative_path.as_str())
        .or_else(|| empty_dirs.first().map(String::as_str))
        .unwrap_or("")
        .to_string();
    let mut progress =
        ProgressTracker::new(&session_id, "send", &peer_name, total_files, total_bytes);
    progress.emit_forced(&sink, &first_name, 0, 0, TransferStatus::Pending);

    if *ctrl_rx.borrow_and_update() == ControlState::Cancelled {
        progress.emit_forced(&sink, &first_name, 0, 0, TransferStatus::Cancelled);
        manager.cleanup_control(&session_id, TransferDirection::Send).await;
        return;
    }

    // Connect TCP + mutual TLS 1.3 with cancellation monitoring
    let pinned_pubkey = expected_pubkey;
    let stream = {
        let connect_fut = tokio::time::timeout(
            CONNECT_TIMEOUT,
            connect_tuned_tls(target_addr, &manager.identity, expected_pubkey),
        );
        tokio::pin!(connect_fut);
        loop {
            tokio::select! {
                biased;
                changed = ctrl_rx.changed() => {
                    if changed.is_err() || *ctrl_rx.borrow_and_update() == ControlState::Cancelled {
                        progress.emit_forced(&sink, &first_name, 0, 0, TransferStatus::Cancelled);
                        manager.cleanup_control(&session_id, TransferDirection::Send).await;
                        return;
                    }
                }
                res = &mut connect_fut => {
                    match res {
                        Ok(Ok(s)) => break s,
                        Ok(Err(e)) => {
                            progress.emit_forced(&sink, &first_name, 0, 0, TransferStatus::Error);
                            sink.on_error(TransferErrorEvent {
                                session_id: session_id.clone(),
                                direction: "send".to_string(),
                                message: format!("Failed to connect to {peer_name} ({target_addr}): {e}"),
                                is_rejection: false,
                            });
                            manager.cleanup_control(&session_id, TransferDirection::Send).await;
                            return;
                        }
                        Err(_) => {
                            progress.emit_forced(&sink, &first_name, 0, 0, TransferStatus::Error);
                            sink.on_error(TransferErrorEvent {
                                session_id: session_id.clone(),
                                direction: "send".to_string(),
                                message: format!("Timed out connecting to {peer_name} ({target_addr})"),
                                is_rejection: false,
                            });
                            manager.cleanup_control(&session_id, TransferDirection::Send).await;
                            return;
                        }
                    }
                }
            }
        }
    };

    let (read_half, mut write_half) = tokio::io::split(stream);
    let (mut frame_rx, mut reader_handle) = spawn_frame_reader(read_half, 32, MAX_CHUNK_SIZE, false);

    let manifest: Vec<FileManifestEntry> = files.iter().map(|(_, e)| e.clone()).collect();
    let offer = Frame::Offer(OfferPayload {
        session_id: session_id.clone(),
        sender_id: local_id,
        sender_name: local_name,
        sender_ip: local_ip,
        files: manifest,
        total_bytes,
        protocol_version: PROTOCOL_VERSION,
        capabilities: vec!["tls13".to_string(), "block-root-v3".to_string()],
        preferred_chunk_size: CHUNK_SIZE as u32,
        empty_dirs,
    });

    match write_data_with_cancel(write_frame(&mut write_half, &offer), &mut ctrl_rx).await {
        DataWriteOutcome::Ok => {}
        DataWriteOutcome::Cancelled => {
            reader_handle.abort();
            let _ = write_half.shutdown().await;
            progress.emit_forced(&sink, &first_name, 0, 0, TransferStatus::Cancelled);
            manager.cleanup_control(&session_id, TransferDirection::Send).await;
            return;
        }
        DataWriteOutcome::Failed(e) => {
            reader_handle.abort();
            progress.emit_forced(&sink, &first_name, 0, 0, TransferStatus::Error);
            sink.on_error(TransferErrorEvent {
                session_id: session_id.clone(),
                direction: "send".to_string(),
                message: format!("Failed to send transfer offer: {e}"),
                is_rejection: false,
            });
            manager.cleanup_control(&session_id, TransferDirection::Send).await;
            return;
        }
    }

    let mut hb_ticker = tokio::time::interval(HEARTBEAT_INTERVAL);
    hb_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let offer_deadline = tokio::time::sleep(PENDING_OFFER_TIMEOUT + Duration::from_secs(15));
    tokio::pin!(offer_deadline);

    let (negotiated_chunk_size, resume_token) = loop {
        tokio::select! {
            biased;
            changed = ctrl_rx.changed() => {
                if changed.is_err() || *ctrl_rx.borrow_and_update() == ControlState::Cancelled {
                    let _ = write_frame_timeout(&mut write_half, &Frame::Cancel {
                        session_id: session_id.clone(),
                        reason: "Cancelled by sender".to_string(),
                    }).await;
                    reader_handle.abort();
                    progress.emit_forced(&sink, &first_name, 0, 0, TransferStatus::Cancelled);
                    manager.cleanup_control(&session_id, TransferDirection::Send).await;
                    return;
                }
            }
            _ = hb_ticker.tick() => {
                if write_frame_timeout(&mut write_half, &Frame::Heartbeat {
                    session_id: session_id.clone(),
                }).await.is_err() {
                    reader_handle.abort();
                    progress.emit_forced(&sink, &first_name, 0, 0, TransferStatus::Error);
                    sink.on_error(TransferErrorEvent {
                        session_id: session_id.clone(),
                        direction: "send".to_string(),
                        message: "Connection lost while waiting for receiver response".to_string(),
                        is_rejection: false,
                    });
                    manager.cleanup_control(&session_id, TransferDirection::Send).await;
                    return;
                }
            }
            _ = &mut offer_deadline => {
                let _ = write_frame_timeout(&mut write_half, &Frame::Cancel {
                    session_id: session_id.clone(),
                    reason: "Offer timed out".to_string(),
                }).await;
                reader_handle.abort();
                progress.emit_forced(&sink, &first_name, 0, 0, TransferStatus::Error);
                sink.on_error(TransferErrorEvent {
                    session_id: session_id.clone(),
                    direction: "send".to_string(),
                    message: format!("{peer_name} did not respond in time"),
                    is_rejection: false,
                });
                manager.cleanup_control(&session_id, TransferDirection::Send).await;
                return;
            }
            maybe_frame = frame_rx.recv() => {
                match maybe_frame {
                    Some(Ok(Frame::Accept { session_id: ack_sid, negotiated_chunk_size, resume_token, .. }))
                        if ack_sid == session_id =>
                    {
                        break (clamp_chunk_size(negotiated_chunk_size), resume_token);
                    }
                    Some(Ok(Frame::Reject { session_id: rsid, reason, .. })) if rsid == session_id => {
                        reader_handle.abort();
                        progress.emit_forced(&sink, &first_name, 0, 0, TransferStatus::Cancelled);
                        sink.on_error(TransferErrorEvent {
                            session_id: session_id.clone(),
                            direction: "send".to_string(),
                            message: format!("Transfer rejected by {peer_name}: {reason}"),
                            is_rejection: true,
                        });
                        manager.cleanup_control(&session_id, TransferDirection::Send).await;
                        return;
                    }
                    Some(Ok(Frame::Cancel { session_id: csid, .. })) if csid == session_id => {
                        reader_handle.abort();
                        progress.emit_forced(&sink, &first_name, 0, 0, TransferStatus::Cancelled);
                        manager.cleanup_control(&session_id, TransferDirection::Send).await;
                        return;
                    }
                    Some(Ok(Frame::Heartbeat { .. })) => {}
                    Some(Ok(_)) => {
                        reader_handle.abort();
                        progress.emit_forced(&sink, &first_name, 0, 0, TransferStatus::Error);
                        sink.on_error(TransferErrorEvent {
                            session_id: session_id.clone(),
                            direction: "send".to_string(),
                            message: "Unexpected frame received while waiting for Accept".to_string(),
                            is_rejection: false,
                        });
                        manager.cleanup_control(&session_id, TransferDirection::Send).await;
                        return;
                    }
                    Some(Err(e)) => {
                        reader_handle.abort();
                        progress.emit_forced(&sink, &first_name, 0, 0, TransferStatus::Error);
                        sink.on_error(TransferErrorEvent {
                            session_id: session_id.clone(),
                            direction: "send".to_string(),
                            message: format!("Connection lost while waiting for approval: {e}"),
                            is_rejection: false,
                        });
                        manager.cleanup_control(&session_id, TransferDirection::Send).await;
                        return;
                    }
                    None => {
                        reader_handle.abort();
                        progress.emit_forced(&sink, &first_name, 0, 0, TransferStatus::Error);
                        sink.on_error(TransferErrorEvent {
                            session_id: session_id.clone(),
                            direction: "send".to_string(),
                            message: "Peer closed connection before accepting transfer".to_string(),
                            is_rejection: false,
                        });
                        manager.cleanup_control(&session_id, TransferDirection::Send).await;
                        return;
                    }
                }
            }
        }
    };

    let mut chunk_buf = vec![0u8; negotiated_chunk_size];
    let mut file_idx: usize = 0;
    let mut completed_bytes: u64 = 0;
    let mut resume_state_opt: Option<(u64, Option<[u8; 32]>)> = None;
    let mut file_block_hashes: Vec<[u8; 32]> = Vec::new();
    let mut last_sent_file_root: Option<(u32, [u8; 32])> = None;
    let mut remote_paused = false;

    while file_idx < files.len() {
        let (local_path, entry) = &files[file_idx];

        let outcome = send_single_file(
            &session_id,
            local_path,
            entry,
            completed_bytes,
            resume_state_opt.take(),
            &mut file_block_hashes,
            &mut last_sent_file_root,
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
                file_block_hashes.clear();
                last_sent_file_root = None;
                file_idx += 1;
                if file_idx < files.len() {
                    progress.maybe_emit(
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
                let _ = write_half.shutdown().await;
                progress.emit_forced(
                    &sink,
                    &entry.relative_path,
                    entry.index,
                    completed_bytes,
                    TransferStatus::Cancelled,
                );
                manager.cleanup_control(&session_id, TransferDirection::Send).await;
                return;
            }
            SendFileOutcome::FatalError(message) => {
                let _ = write_frame_timeout(
                    &mut write_half,
                    &Frame::Cancel {
                        session_id: session_id.clone(),
                        reason: message.clone(),
                    },
                )
                .await;
                let _ = write_half.shutdown().await;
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
                    is_rejection: false,
                });
                manager.cleanup_control(&session_id, TransferDirection::Send).await;
                return;
            }
            SendFileOutcome::Disconnected => {
                reader_handle.abort();
                drop(write_half);
                remote_paused = false;

                match sender_reconnect_loop(
                    &manager.identity,
                    &peer_id,
                    &peers,
                    &mut target_addr,
                    pinned_pubkey,
                    &session_id,
                    &resume_token,
                    negotiated_chunk_size,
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
                        tail_block_hash,
                    } => {
                        write_half = new_writer;
                        frame_rx = new_rx;
                        reader_handle = new_handle;
                        resume_state_opt = Some((resume_offset, tail_block_hash));
                    }
                    ReconnectOutcome::Cancelled => {
                        progress.emit_forced(
                            &sink,
                            &entry.relative_path,
                            entry.index,
                            completed_bytes,
                            TransferStatus::Cancelled,
                        );
                        manager.cleanup_control(&session_id, TransferDirection::Send).await;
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
                            is_rejection: false,
                        });
                        manager.cleanup_control(&session_id, TransferDirection::Send).await;
                        return;
                    }
                }
            }
        }
    }

    reader_handle.abort();
    let _ = write_half.shutdown().await;
    let last_name = files
        .last()
        .map(|(_, e)| e.relative_path.as_str())
        .unwrap_or(&first_name);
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
    manager.cleanup_control(&session_id, TransferDirection::Send).await;
}

fn handle_control_frame(
    frame_res: Option<Result<Frame, ProtocolError>>,
    session_id: &str,
    remote_paused: &mut bool,
) -> ControlFrameEffect {
    match frame_res {
        Some(Ok(Frame::VerifyOk { file_index })) => ControlFrameEffect::VerifyOk(file_index),
        Some(Ok(Frame::VerifyErr { message, .. })) => ControlFrameEffect::VerifyErr(message),
        Some(Ok(Frame::Cancel { session_id: sid, .. })) if sid == session_id => {
            ControlFrameEffect::Outcome(SendFileOutcome::Cancelled)
        }
        Some(Ok(Frame::Pause { session_id: sid })) if sid == session_id => {
            *remote_paused = true;
            ControlFrameEffect::ResetVerifyDeadline
        }
        Some(Ok(Frame::Unpause { session_id: sid })) if sid == session_id => {
            *remote_paused = false;
            ControlFrameEffect::ResetVerifyDeadline
        }
        Some(Ok(Frame::ResumeAck { .. })) => {
            *remote_paused = false;
            ControlFrameEffect::ResetVerifyDeadline
        }
        Some(Ok(Frame::Heartbeat { .. })) => ControlFrameEffect::ResetVerifyDeadline,
        Some(Ok(_)) => ControlFrameEffect::Continue,
        Some(Err(ProtocolError::Io(_))) | None => {
            ControlFrameEffect::Outcome(SendFileOutcome::Disconnected)
        }
        Some(Err(proto_err)) => ControlFrameEffect::Outcome(SendFileOutcome::FatalError(format!(
            "Protocol error: {proto_err}"
        ))),
    }
}

async fn write_data_with_cancel<F>(
    write_fut: F,
    ctrl_rx: &mut watch::Receiver<ControlState>,
) -> DataWriteOutcome
where
    F: std::future::Future<Output = Result<(), ProtocolError>>,
{
    if *ctrl_rx.borrow_and_update() == ControlState::Cancelled {
        return DataWriteOutcome::Cancelled;
    }
    let timed = tokio::time::timeout(DATA_WRITE_TIMEOUT, write_fut);
    tokio::pin!(timed);
    loop {
        tokio::select! {
            biased;
            changed = ctrl_rx.changed() => {
                if changed.is_err() || *ctrl_rx.borrow_and_update() == ControlState::Cancelled {
                    return DataWriteOutcome::Cancelled;
                }
            }
            res = &mut timed => {
                return match res {
                    Ok(Ok(())) => DataWriteOutcome::Ok,
                    Ok(Err(e)) => DataWriteOutcome::Failed(e.to_string()),
                    Err(_) => DataWriteOutcome::Failed("data write timed out".to_string()),
                };
            }
        }
    }
}

async fn drain_frame_error_or_disconnect(
    frame_rx: &mut mpsc::Receiver<Result<Frame, ProtocolError>>,
    session_id: &str,
) -> SendFileOutcome {
    loop {
        match frame_rx.try_recv() {
            Ok(Ok(Frame::VerifyErr { message, .. })) => {
                return SendFileOutcome::FatalError(message);
            }
            Ok(Ok(Frame::Cancel { session_id: sid, .. })) if sid == session_id => {
                return SendFileOutcome::Cancelled;
            }
            Ok(Ok(_)) => {}
            Ok(Err(ProtocolError::Io(_))) | Err(mpsc::error::TryRecvError::Disconnected) => {
                return SendFileOutcome::Disconnected;
            }
            Ok(Err(proto_err)) => {
                return SendFileOutcome::FatalError(format!("Protocol error: {proto_err}"));
            }
            Err(mpsc::error::TryRecvError::Empty) => break,
        }
    }

    let deadline = tokio::time::Instant::now() + VERIFY_ERR_DRAIN_WAIT;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return SendFileOutcome::Disconnected;
        }
        match tokio::time::timeout(remaining, frame_rx.recv()).await {
            Ok(Some(Ok(Frame::VerifyErr { message, .. }))) => {
                return SendFileOutcome::FatalError(message);
            }
            Ok(Some(Ok(Frame::Cancel { session_id: sid, .. }))) if sid == session_id => {
                return SendFileOutcome::Cancelled;
            }
            Ok(Some(Ok(_))) => continue,
            Ok(Some(Err(ProtocolError::Io(_)))) | Ok(None) | Err(_) => {
                return SendFileOutcome::Disconnected;
            }
            Ok(Some(Err(proto_err))) => {
                return SendFileOutcome::FatalError(format!("Protocol error: {proto_err}"));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn wait_while_paused(
    session_id: &str,
    entry: &FileManifestEntry,
    bytes_transferred: u64,
    remote_paused: &mut bool,
    write_half: &mut TlsWriteHalf,
    frame_rx: &mut mpsc::Receiver<Result<Frame, ProtocolError>>,
    ctrl_rx: &mut watch::Receiver<ControlState>,
    progress: &mut ProgressTracker,
    sink: &Arc<dyn TransferEventSink>,
) -> Result<(), SendFileOutcome> {
    loop {
        match frame_rx.try_recv() {
            Ok(frame_res) => match handle_control_frame(Some(frame_res), session_id, remote_paused) {
                ControlFrameEffect::Outcome(o) => return Err(o),
                ControlFrameEffect::VerifyErr(msg) => return Err(SendFileOutcome::FatalError(msg)),
                ControlFrameEffect::Continue
                | ControlFrameEffect::ResetVerifyDeadline
                | ControlFrameEffect::VerifyOk(_) => {}
            },
            Err(mpsc::error::TryRecvError::Empty) => break,
            Err(mpsc::error::TryRecvError::Disconnected) => return Err(SendFileOutcome::Disconnected),
        }
    }

    let initial_state = *ctrl_rx.borrow_and_update();
    if initial_state == ControlState::Cancelled {
        let _ = write_frame_timeout(
            write_half,
            &Frame::Cancel {
                session_id: session_id.to_string(),
                reason: "Cancelled by sender".to_string(),
            },
        )
        .await;
        return Err(SendFileOutcome::Cancelled);
    }
    if initial_state != ControlState::Paused && !*remote_paused {
        return Ok(());
    }

    let mut sent_local_pause_frame = false;
    let mut emitted_paused_by: Option<&'static str> = None;
    let mut hb_ticker = tokio::time::interval_at(
        tokio::time::Instant::now() + HEARTBEAT_INTERVAL,
        HEARTBEAT_INTERVAL,
    );
    hb_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        let st = *ctrl_rx.borrow_and_update();
        if st == ControlState::Cancelled {
            let _ = write_frame_timeout(
                write_half,
                &Frame::Cancel {
                    session_id: session_id.to_string(),
                    reason: "Cancelled by sender".to_string(),
                },
            )
            .await;
            return Err(SendFileOutcome::Cancelled);
        }

        if st == ControlState::Paused && !sent_local_pause_frame {
            if write_frame_timeout(
                write_half,
                &Frame::Pause {
                    session_id: session_id.to_string(),
                },
            )
            .await
            .is_err()
            {
                return Err(SendFileOutcome::Disconnected);
            }
            sent_local_pause_frame = true;
        } else if st == ControlState::Running && sent_local_pause_frame {
            if write_frame_timeout(
                write_half,
                &Frame::Unpause {
                    session_id: session_id.to_string(),
                },
            )
            .await
            .is_err()
            {
                return Err(SendFileOutcome::Disconnected);
            }
            sent_local_pause_frame = false;
        }

        if st != ControlState::Paused && !*remote_paused {
            break;
        }

        let desired_paused_by = if st == ControlState::Paused {
            Some("local")
        } else {
            Some("remote")
        };
        if desired_paused_by != emitted_paused_by {
            progress.reset_speed_window();
            progress.emit_forced_with_pause(
                sink,
                &entry.relative_path,
                entry.index,
                bytes_transferred,
                TransferStatus::Paused,
                desired_paused_by,
            );
            emitted_paused_by = desired_paused_by;
        }

        tokio::select! {
            biased;
            changed = ctrl_rx.changed() => {
                if changed.is_err() {
                    return Err(SendFileOutcome::Cancelled);
                }
            }
            _ = hb_ticker.tick() => {
                if write_frame_timeout(
                    write_half,
                    &Frame::Heartbeat {
                        session_id: session_id.to_string(),
                    },
                )
                .await
                .is_err()
                {
                    return Err(SendFileOutcome::Disconnected);
                }
            }
            maybe_frame = frame_rx.recv() => {
                match handle_control_frame(maybe_frame, session_id, remote_paused) {
                    ControlFrameEffect::Outcome(o) => return Err(o),
                    ControlFrameEffect::VerifyErr(msg) => return Err(SendFileOutcome::FatalError(msg)),
                    ControlFrameEffect::Continue
                    | ControlFrameEffect::ResetVerifyDeadline
                    | ControlFrameEffect::VerifyOk(_) => {}
                }
            }
        }
    }

    progress.reset_speed_window();
    progress.emit_forced(
        sink,
        &entry.relative_path,
        entry.index,
        bytes_transferred,
        TransferStatus::Transferring,
    );
    Ok(())
}

async fn compute_file_block_root_cancellable(
    local_path: &Path,
    expected_size: u64,
    ctrl_rx: &mut watch::Receiver<ControlState>,
) -> Result<[u8; 32], SendFileOutcome> {
    if *ctrl_rx.borrow_and_update() == ControlState::Cancelled {
        return Err(SendFileOutcome::Cancelled);
    }
    let path = super::fs_ops::to_long_path(local_path);
    let display_path = local_path.display().to_string();
    let cancelled = Arc::new(AtomicBool::new(false));
    let cancelled_bg = Arc::clone(&cancelled);

    let mut handle = tokio::task::spawn_blocking(move || -> Result<[u8; 32], String> {
        use std::io::Read;
        let mut f = std::fs::File::open(&path)
            .map_err(|e| format!("Failed to open '{display_path}': {e}"))?;
        let mut buf = vec![0u8; 256 * 1024];
        let mut block_hashes: Vec<[u8; 32]> = Vec::new();
        let mut block_index: u64 = 0;
        let mut bytes_in_block: usize = 0;
        let mut hasher = crate::crypto::new_block_hasher(0);
        let mut total_read: u64 = 0;

        loop {
            if cancelled_bg.load(Ordering::Relaxed) {
                return Err("cancelled".to_string());
            }
            let space = BLOCK_SIZE - bytes_in_block;
            let to_read = buf.len().min(space);
            let n = match f.read(&mut buf[..to_read]) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("Failed reading '{display_path}': {e}")),
            };
            hasher.update(&buf[..n]);
            bytes_in_block += n;
            total_read = total_read.saturating_add(n as u64);
            if bytes_in_block == BLOCK_SIZE {
                block_hashes.push(*hasher.finalize().as_bytes());
                block_index += 1;
                bytes_in_block = 0;
                hasher = crate::crypto::new_block_hasher(block_index);
            }
        }

        if total_read != expected_size {
            return Err(format!(
                "Source file '{display_path}' size changed during resume verification"
            ));
        }
        if bytes_in_block > 0 {
            block_hashes.push(*hasher.finalize().as_bytes());
        }
        Ok(crate::crypto::compute_file_block_root(
            expected_size,
            BLOCK_SIZE as u32,
            &block_hashes,
        ))
    });

    loop {
        tokio::select! {
            biased;
            changed = ctrl_rx.changed() => {
                if changed.is_err() || *ctrl_rx.borrow_and_update() == ControlState::Cancelled {
                    cancelled.store(true, Ordering::Relaxed);
                    return Err(SendFileOutcome::Cancelled);
                }
            }
            res = &mut handle => {
                return match res {
                    Ok(Ok(root)) => Ok(root),
                    Ok(Err(msg)) => {
                        if cancelled.load(Ordering::Relaxed) {
                            Err(SendFileOutcome::Cancelled)
                        } else {
                            Err(SendFileOutcome::FatalError(msg))
                        }
                    }
                    Err(e) => Err(SendFileOutcome::FatalError(format!(
                        "Block-Root computation task panicked: {e}"
                    ))),
                };
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_single_file(
    session_id: &str,
    local_path: &Path,
    entry: &FileManifestEntry,
    completed_bytes: u64,
    resume_state: Option<(u64, Option<[u8; 32]>)>,
    block_hashes: &mut Vec<[u8; 32]>,
    last_sent_file_root: &mut Option<(u32, [u8; 32])>,
    remote_paused: &mut bool,
    write_half: &mut TlsWriteHalf,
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

    if let Ok(fmeta) = file.metadata().await {
        let cur_mod = fmeta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if fmeta.len() != entry.size || (entry.modified_unix > 0 && cur_mod != entry.modified_unix) {
            return SendFileOutcome::FatalError(format!(
                "Source file '{}' changed on disk since transfer started",
                entry.relative_path
            ));
        }
    }

    if let Err(outcome) = wait_while_paused(
        session_id,
        entry,
        completed_bytes,
        remote_paused,
        write_half,
        frame_rx,
        ctrl_rx,
        progress,
        sink,
    )
    .await
    {
        return outcome;
    }

    let prep = match resume_state {
        None => {
            block_hashes.clear();
            *last_sent_file_root = None;
            let start_frame = Frame::FileStart {
                file_index: entry.index,
                relative_path: entry.relative_path.clone(),
                total_size: entry.size,
            };
            match write_data_with_cancel(write_frame(write_half, &start_frame), ctrl_rx).await {
                DataWriteOutcome::Ok => {}
                DataWriteOutcome::Cancelled => return SendFileOutcome::Cancelled,
                DataWriteOutcome::Failed(_) => {
                    return drain_frame_error_or_disconnect(frame_rx, session_id).await;
                }
            }
            progress.maybe_emit(
                sink,
                &entry.relative_path,
                entry.index,
                completed_bytes,
                TransferStatus::Transferring,
            );
            ResumePrep::Stream {
                acc: Box::new(BlockDigestAccumulator::new()),
                offset: 0,
            }
        }
        Some((offset, None)) if entry.size > 0 && offset == entry.size => {
            let blake3_hash = match *last_sent_file_root {
                Some((cached_idx, cached_root)) if cached_idx == entry.index => cached_root,
                _ => match compute_file_block_root_cancellable(local_path, entry.size, ctrl_rx)
                    .await
                {
                    Ok(root) => root,
                    Err(outcome) => return outcome,
                },
            };
            progress.reset_speed_window();
            progress.emit_forced(
                sink,
                &entry.relative_path,
                entry.index,
                completed_bytes.saturating_add(entry.size),
                TransferStatus::Transferring,
            );
            ResumePrep::AlreadyCompleted(blake3_hash)
        }
        Some((offset, tail_block_hash)) => {
            if offset > entry.size || offset % (BLOCK_SIZE as u64) != 0 {
                return SendFileOutcome::FatalError(format!(
                    "Invalid resume offset {} for '{}' (size {})",
                    offset, entry.relative_path, entry.size
                ));
            }
            let block_count = (offset / (BLOCK_SIZE as u64)) as usize;
            if block_count > block_hashes.len() {
                return SendFileOutcome::FatalError(format!(
                    "Receiver requested resume offset {} beyond sent blocks",
                    offset
                ));
            }
            if block_count > 0 && tail_block_hash != Some(block_hashes[block_count - 1]) {
                return SendFileOutcome::FatalError(format!(
                    "Tail block digest mismatch on resume for '{}'",
                    entry.relative_path
                ));
            }
            block_hashes.truncate(block_count);
            if let Err(e) = file.seek(SeekFrom::Start(offset)).await {
                return SendFileOutcome::FatalError(format!(
                    "Failed to seek '{}' to offset {offset}: {e}",
                    local_path.display()
                ));
            }
            progress.reset_speed_window();
            progress.emit_forced(
                sink,
                &entry.relative_path,
                entry.index,
                completed_bytes.saturating_add(offset),
                TransferStatus::Transferring,
            );
            ResumePrep::Stream {
                acc: Box::new(BlockDigestAccumulator::from_prefix(block_hashes.clone())),
                offset,
            }
        }
    };

    let blake3_hash: [u8; 32] = match prep {
        ResumePrep::AlreadyCompleted(root) => root,
        ResumePrep::Stream {
            mut acc,
            offset: mut file_offset,
        } => {
            while file_offset < entry.size {
                if let Err(outcome) = wait_while_paused(
                    session_id,
                    entry,
                    completed_bytes.saturating_add(file_offset),
                    remote_paused,
                    write_half,
                    frame_rx,
                    ctrl_rx,
                    progress,
                    sink,
                )
                .await
                {
                    return outcome;
                }

                // 32-bit safe length bounding (`AUD-043`)
                let remaining = entry.size - file_offset;
                let target_len = remaining.min(chunk_buf.len() as u64) as usize;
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

                acc.update(&chunk_buf[..filled]);
                if acc.completed_count() > block_hashes.len() {
                    if let Some(h) = acc.last_completed_block() {
                        block_hashes.push(h);
                    }
                }

                match write_data_with_cancel(
                    write_chunk_slice(write_half, file_offset, &chunk_buf[..filled]),
                    ctrl_rx,
                )
                .await
                {
                    DataWriteOutcome::Ok => {}
                    DataWriteOutcome::Cancelled => return SendFileOutcome::Cancelled,
                    DataWriteOutcome::Failed(_) => {
                        return drain_frame_error_or_disconnect(frame_rx, session_id).await;
                    }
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
            (*acc).finalize_root(entry.size)
        }
    };

    *last_sent_file_root = Some((entry.index, blake3_hash));

    let end_frame = Frame::FileEnd {
        file_index: entry.index,
        blake3_hash,
    };
    match write_data_with_cancel(write_frame(write_half, &end_frame), ctrl_rx).await {
        DataWriteOutcome::Ok => {}
        DataWriteOutcome::Cancelled => return SendFileOutcome::Cancelled,
        DataWriteOutcome::Failed(_) => {
            return drain_frame_error_or_disconnect(frame_rx, session_id).await;
        }
    }

    let verify_deadline = tokio::time::sleep(IDLE_READ_TIMEOUT);
    tokio::pin!(verify_deadline);
    loop {
        tokio::select! {
            biased;
            changed = ctrl_rx.changed() => {
                if changed.is_err() || *ctrl_rx.borrow_and_update() == ControlState::Cancelled {
                    let _ = write_frame_timeout(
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
            _ = &mut verify_deadline => {
                return SendFileOutcome::Disconnected;
            }
            maybe_frame = frame_rx.recv() => {
                match handle_control_frame(maybe_frame, session_id, remote_paused) {
                    ControlFrameEffect::VerifyOk(file_index) if file_index == entry.index => {
                        return SendFileOutcome::Completed;
                    }
                    ControlFrameEffect::VerifyOk(_) | ControlFrameEffect::Continue => {}
                    ControlFrameEffect::VerifyErr(message) => {
                        return SendFileOutcome::FatalError(format!(
                            "Integrity verification failed for '{}': {message}",
                            entry.relative_path
                        ));
                    }
                    ControlFrameEffect::ResetVerifyDeadline => {
                        verify_deadline.as_mut().reset(tokio::time::Instant::now() + IDLE_READ_TIMEOUT);
                    }
                    ControlFrameEffect::Outcome(outcome) => return outcome,
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn sender_reconnect_loop(
    identity: &DeviceIdentity,
    peer_id: &str,
    peers: &Arc<RwLock<HashMap<String, PeerEntry>>>,
    target_addr: &mut SocketAddr,
    pinned_pubkey: [u8; 32],
    session_id: &str,
    resume_token: &str,
    negotiated_chunk_size: usize,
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
        if *ctrl_rx.borrow_and_update() != ControlState::Paused {
            progress.reset_speed_window();
            progress.emit_forced(
                sink,
                &entry.relative_path,
                entry.index,
                completed_bytes,
                TransferStatus::Reconnecting,
            );
        }

        let delays: &[u64] = if manual_immediate_attempt {
            &[0, 1, 2, 4, 8, 16]
        } else {
            &RECONNECT_BACKOFF_SECS
        };

        let mut hit_pause = false;
        for &delay_secs in delays {
            if *ctrl_rx.borrow_and_update() == ControlState::Paused {
                hit_pause = true;
                break;
            }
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
                                    hit_pause = true;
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
                if hit_pause {
                    break;
                }
            }

            if *ctrl_rx.borrow_and_update() == ControlState::Cancelled {
                return ReconnectOutcome::Cancelled;
            }

            if let Some(entry_peer) = peers.read().await.get(peer_id) {
                if let Ok(ip) = entry_peer.info.ip.parse::<IpAddr>() {
                    if entry_peer.info.port > 0 {
                        *target_addr = SocketAddr::new(ip, entry_peer.info.port);
                    }
                }
            }

            match attempt_resume_handshake(
                identity,
                *target_addr,
                pinned_pubkey,
                session_id,
                resume_token,
                negotiated_chunk_size,
                entry.index,
                ctrl_rx,
            )
            .await
            {
                HandshakeAttempt::Success {
                    write_half,
                    frame_rx,
                    reader_handle,
                    resume_offset,
                    tail_block_hash,
                } => {
                    return ReconnectOutcome::Reconnected {
                        write_half,
                        frame_rx,
                        reader_handle,
                        resume_offset,
                        tail_block_hash,
                    };
                }
                HandshakeAttempt::Paused => {
                    hit_pause = true;
                    break;
                }
                HandshakeAttempt::Retry => continue,
                HandshakeAttempt::Cancelled => return ReconnectOutcome::Cancelled,
                HandshakeAttempt::Fatal(msg) => return ReconnectOutcome::FatalError(msg),
            }
        }

        if !hit_pause {
            ctrl_tx.send_if_modified(|state| {
                if *state == ControlState::Cancelled {
                    false
                } else {
                    *state = ControlState::Paused;
                    true
                }
            });
        }
        match *ctrl_rx.borrow_and_update() {
            ControlState::Cancelled => return ReconnectOutcome::Cancelled,
            ControlState::Running => {
                manual_immediate_attempt = true;
                continue;
            }
            ControlState::Paused => {}
        }
        progress.reset_speed_window();
        progress.emit_forced_with_pause(
            sink,
            &entry.relative_path,
            entry.index,
            completed_bytes,
            TransferStatus::Paused,
            Some("local"),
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
        write_half: TlsWriteHalf,
        frame_rx: mpsc::Receiver<Result<Frame, ProtocolError>>,
        reader_handle: tokio::task::JoinHandle<()>,
        resume_offset: u64,
        tail_block_hash: Option<[u8; 32]>,
    },
    Paused,
    Retry,
    Cancelled,
    Fatal(String),
}

#[allow(clippy::too_many_arguments)]
async fn attempt_resume_handshake(
    identity: &DeviceIdentity,
    target_addr: SocketAddr,
    pinned_pubkey: [u8; 32],
    session_id: &str,
    resume_token: &str,
    negotiated_chunk_size: usize,
    file_index: u32,
    ctrl_rx: &mut watch::Receiver<ControlState>,
) -> HandshakeAttempt {
    match *ctrl_rx.borrow_and_update() {
        ControlState::Cancelled => return HandshakeAttempt::Cancelled,
        ControlState::Paused => return HandshakeAttempt::Paused,
        ControlState::Running => {}
    }

    let connect_fut = tokio::time::timeout(
        CONNECT_TIMEOUT,
        connect_tuned_tls(target_addr, identity, pinned_pubkey),
    );
    tokio::pin!(connect_fut);

    let stream = loop {
        tokio::select! {
            biased;
            changed = ctrl_rx.changed() => {
                if changed.is_err() {
                    return HandshakeAttempt::Cancelled;
                }
                match *ctrl_rx.borrow_and_update() {
                    ControlState::Cancelled => return HandshakeAttempt::Cancelled,
                    ControlState::Paused => return HandshakeAttempt::Paused,
                    ControlState::Running => continue,
                }
            }
            res = &mut connect_fut => {
                match res {
                    Ok(Ok(s)) => break s,
                    _ => return HandshakeAttempt::Retry,
                }
            }
        }
    };

    let (read_half, mut write_half) = tokio::io::split(stream);
    let (mut frame_rx, reader_handle) = spawn_frame_reader(read_half, 32, negotiated_chunk_size, false);

    if write_frame_timeout(
        &mut write_half,
        &Frame::ResumeReq {
            session_id: session_id.to_string(),
            file_index,
            resume_token: resume_token.to_string(),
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
                if changed.is_err() {
                    reader_handle.abort();
                    return HandshakeAttempt::Cancelled;
                }
                let st = *ctrl_rx.borrow_and_update();
                match st {
                    ControlState::Cancelled => {
                        let _ = write_frame_timeout(&mut write_half, &Frame::Cancel {
                            session_id: session_id.to_string(),
                            reason: "Cancelled by sender".to_string(),
                        }).await;
                        reader_handle.abort();
                        return HandshakeAttempt::Cancelled;
                    }
                    ControlState::Paused => {
                        reader_handle.abort();
                        return HandshakeAttempt::Paused;
                    }
                    ControlState::Running => {}
                }
            }
            _ = &mut deadline => {
                reader_handle.abort();
                return HandshakeAttempt::Retry;
            }
            maybe_frame = frame_rx.recv() => {
                match maybe_frame {
                    Some(Ok(Frame::ResumeAck { file_index: ack_idx, offset, tail_block_hash })) if ack_idx == file_index => {
                        return HandshakeAttempt::Success {
                            write_half,
                            frame_rx,
                            reader_handle,
                            resume_offset: offset,
                            tail_block_hash,
                        };
                    }
                    Some(Ok(Frame::Reject { session_id: sid, reason, retryable })) if sid == session_id => {
                        reader_handle.abort();
                        if retryable {
                            return HandshakeAttempt::Retry;
                        }
                        return HandshakeAttempt::Fatal(format!("Resume rejected by receiver: {reason}"));
                    }
                    Some(Ok(Frame::Cancel { session_id: sid, .. })) if sid == session_id => {
                        reader_handle.abort();
                        return HandshakeAttempt::Cancelled;
                    }
                    Some(Ok(_)) => continue,
                    Some(Err(ProtocolError::Io(_))) | None => {
                        reader_handle.abort();
                        return HandshakeAttempt::Retry;
                    }
                    Some(Err(proto_err)) => {
                        reader_handle.abort();
                        return HandshakeAttempt::Fatal(format!("Protocol error on resume: {proto_err}"));
                    }
                }
            }
        }
    }
}
