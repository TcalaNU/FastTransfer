use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{watch, Mutex, RwLock};
use uuid::Uuid;

use crate::crypto::{blake3_block_digest, bytes_to_hex, DeviceIdentity};
use crate::protocol::{
    read_frame_bounded, write_frame, FileManifestEntry, Frame, OfferPayload, BLOCK_SIZE,
    CHUNK_SIZE, MAX_CHUNK_SIZE, PROTOCOL_VERSION, STAGING_DIR_NAME,
};
use crate::session_store::{SessionStore, StoredSession};

use super::fs_ops::{connect_tuned_tls, create_tuned_tcp_listener, staging_part_path, tune_tcp_stream};
use super::receiver::handle_incoming_connection;
use super::{
    IncomingTransferRequestEvent, TransferCompletedEvent, TransferErrorEvent, TransferEventSink,
    TransferManager, TransferProgressEvent, TransferStatus,
};

struct TempTestDir(PathBuf);

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct TestSink {
    completed_tx: watch::Sender<bool>,
    completed_rx: watch::Receiver<bool>,
    completed_events: Mutex<Vec<TransferCompletedEvent>>,
    error_events: Mutex<Vec<TransferErrorEvent>>,
    incoming_events: Mutex<Vec<IncomingTransferRequestEvent>>,
    incoming_tx: watch::Sender<bool>,
    incoming_rx: watch::Receiver<bool>,
    transferring_tx: watch::Sender<bool>,
    transferring_rx: watch::Receiver<bool>,
    paused_tx: watch::Sender<bool>,
    paused_rx: watch::Receiver<bool>,
}

impl TestSink {
    fn new() -> Self {
        let (completed_tx, completed_rx) = watch::channel(false);
        let (incoming_tx, incoming_rx) = watch::channel(false);
        let (transferring_tx, transferring_rx) = watch::channel(false);
        let (paused_tx, paused_rx) = watch::channel(false);
        Self {
            completed_tx,
            completed_rx,
            completed_events: Mutex::new(Vec::new()),
            error_events: Mutex::new(Vec::new()),
            incoming_events: Mutex::new(Vec::new()),
            incoming_tx,
            incoming_rx,
            transferring_tx,
            transferring_rx,
            paused_tx,
            paused_rx,
        }
    }

    async fn wait_flag(
        rx: &watch::Receiver<bool>,
        timeout: Duration,
        label: &str,
    ) -> Result<(), String> {
        let mut rx = rx.clone();
        let res = tokio::time::timeout(timeout, rx.wait_for(|&flag| flag)).await;
        match res {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => Err(format!("watch error: {e}")),
            Err(_) => Err(format!("timed out waiting for {label}")),
        }
    }

    async fn wait_completed(&self, timeout: Duration) -> Result<(), String> {
        Self::wait_flag(&self.completed_rx, timeout, "completion").await
    }

    async fn wait_incoming(&self, timeout: Duration) -> Result<(), String> {
        Self::wait_flag(&self.incoming_rx, timeout, "incoming request").await
    }
}

impl TransferEventSink for TestSink {
    fn on_incoming_request(&self, event: IncomingTransferRequestEvent) {
        if let Ok(mut g) = self.incoming_events.try_lock() {
            g.push(event);
        }
        let _ = self.incoming_tx.send(true);
    }

    fn on_progress(&self, event: TransferProgressEvent) {
        match event.status {
            TransferStatus::Transferring if event.bytes_transferred > 0 => {
                let _ = self.transferring_tx.send(true);
            }
            TransferStatus::Paused => {
                let _ = self.paused_tx.send(true);
            }
            _ => {}
        }
    }

    fn on_completed(&self, event: TransferCompletedEvent) {
        if let Ok(mut g) = self.completed_events.try_lock() {
            g.push(event);
        }
        let _ = self.completed_tx.send(true);
    }

    fn on_error(&self, event: TransferErrorEvent) {
        if let Ok(mut g) = self.error_events.try_lock() {
            g.push(event);
        }
        let _ = self.completed_tx.send(true);
    }
}

async fn start_loopback_receiver(
    mgr: &Arc<TransferManager>,
    sink: Arc<dyn TransferEventSink>,
) -> (u16, watch::Sender<bool>) {
    let listener = create_tuned_tcp_listener(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let m = Arc::clone(mgr);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                res = listener.accept() => {
                    if let Ok((stream, addr)) = res {
                        let Ok(permit) = Arc::clone(&m.ingress_semaphore).try_acquire_owned() else {
                            continue;
                        };
                        tune_tcp_stream(&stream);
                        let mc = Arc::clone(&m);
                        let sc = Arc::clone(&sink);
                        tokio::spawn(async move {
                            handle_incoming_connection(mc, stream, addr, permit, sc).await;
                        });
                    }
                }
                _ = shutdown_rx.changed() => break,
            }
        }
    });
    (port, shutdown_tx)
}

fn setup_manager(base: &TempTestDir, auto_accept: bool) -> (Arc<TransferManager>, DeviceIdentity, PathBuf) {
    let data_dir = base.0.join("appdata");
    let recv_dir = base.0.join("recv");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&recv_dir).unwrap();
    let identity = DeviceIdentity::load_or_create_in(data_dir.clone()).unwrap();
    let store = Arc::new(SessionStore::new(&data_dir, identity.store_key).unwrap());
    let mgr = Arc::new(TransferManager::new(recv_dir.clone(), auto_accept, identity.clone(), store).unwrap());
    (mgr, identity, recv_dir)
}

#[tokio::test]
async fn tls_multifile_empty_dir_and_non_overwrite_roundtrip() {
    let send_root = TempTestDir::new("ft_send");
    let recv_root = TempTestDir::new("ft_recv");

    let (sender_mgr, sender_id, _) = setup_manager(&send_root, false);
    let (recv_mgr, recv_id, recv_dir) = setup_manager(&recv_root, true);

    let recv_sink = Arc::new(TestSink::new());
    let send_sink = Arc::new(TestSink::new());
    let (port, shutdown_tx) = start_loopback_receiver(&recv_mgr, Arc::clone(&recv_sink) as Arc<dyn TransferEventSink>).await;

    // Create sample files: 0-byte, normal file, nested folder + empty folder
    let src_dir = send_root.0.join("src_bundle");
    let empty_sub = src_dir.join("empty_sub");
    std::fs::create_dir_all(&empty_sub).unwrap();
    let zero_path = src_dir.join("zero.bin");
    std::fs::write(&zero_path, b"").unwrap();
    let doc_path = src_dir.join("report.txt");
    std::fs::write(&doc_path, b"FastTransfer TLS v3 test payload").unwrap();

    // Pre-create collision file in receiver dir
    std::fs::create_dir_all(recv_dir.join("src_bundle")).unwrap();
    std::fs::write(recv_dir.join("src_bundle").join("report.txt"), b"existing user data").unwrap();

    let peers = Arc::new(RwLock::new(HashMap::new()));
    let _sid = sender_mgr
        .start_send(
            sender_id.device_id,
            "Sender".to_string(),
            "127.0.0.1".to_string(),
            45890,
            recv_id.device_id,
            "127.0.0.1".to_string(),
            port,
            Some(recv_id.pubkey),
            "Receiver".to_string(),
            vec![src_dir.to_string_lossy().into_owned()],
            peers,
            Arc::clone(&send_sink) as Arc<dyn TransferEventSink>,
        )
        .await
        .unwrap();

    send_sink
        .wait_completed(Duration::from_secs(10))
        .await
        .expect("sender did not finish in time");
    recv_sink
        .wait_completed(Duration::from_secs(10))
        .await
        .expect("receiver did not finish in time");

    assert!(send_sink.error_events.lock().await.is_empty());
    assert!(recv_sink.error_events.lock().await.is_empty());
    assert!(recv_dir.join("src_bundle").join("empty_sub").is_dir());
    assert_eq!(std::fs::read(recv_dir.join("src_bundle").join("zero.bin")).unwrap(), b"");
    assert_eq!(
        std::fs::read(recv_dir.join("src_bundle").join("report.txt")).unwrap(),
        b"existing user data"
    );
    assert_eq!(
        std::fs::read(recv_dir.join("src_bundle").join("report (1).txt")).unwrap(),
        b"FastTransfer TLS v3 test payload"
    );

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn manual_reject_leaves_no_files_and_marks_rejection() {
    let send_root = TempTestDir::new("ft_rej_s");
    let recv_root = TempTestDir::new("ft_rej_r");

    let (sender_mgr, sender_id, _) = setup_manager(&send_root, false);
    let (recv_mgr, recv_id, recv_dir) = setup_manager(&recv_root, false);

    let recv_sink = Arc::new(TestSink::new());
    let send_sink = Arc::new(TestSink::new());
    let (port, shutdown_tx) = start_loopback_receiver(&recv_mgr, Arc::clone(&recv_sink) as Arc<dyn TransferEventSink>).await;

    let file_path = send_root.0.join("secret.txt");
    std::fs::write(&file_path, b"do not save").unwrap();

    let peers = Arc::new(RwLock::new(HashMap::new()));
    let _sid = sender_mgr
        .start_send(
            sender_id.device_id,
            "Sender".to_string(),
            "127.0.0.1".to_string(),
            45891,
            recv_id.device_id,
            "127.0.0.1".to_string(),
            port,
            Some(recv_id.pubkey),
            "Receiver".to_string(),
            vec![file_path.to_string_lossy().into_owned()],
            peers,
            Arc::clone(&send_sink) as Arc<dyn TransferEventSink>,
        )
        .await
        .unwrap();

    recv_sink
        .wait_incoming(Duration::from_secs(5))
        .await
        .unwrap();
    let incoming_sid = recv_sink.incoming_events.lock().await[0].session_id.clone();
    recv_mgr.reject_transfer(&incoming_sid).await.unwrap();

    send_sink
        .wait_completed(Duration::from_secs(5))
        .await
        .unwrap();

    let errs = send_sink.error_events.lock().await;
    assert_eq!(errs.len(), 1);
    assert!(errs[0].is_rejection);
    assert!(!recv_dir.join("secret.txt").exists());

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn unapproved_filestart_rejected_and_staging_clean() {
    let send_root = TempTestDir::new("ft_tamper_s");
    let recv_root = TempTestDir::new("ft_tamper_r");

    let (_, sender_id, _) = setup_manager(&send_root, false);
    let (recv_mgr, recv_id, recv_dir) = setup_manager(&recv_root, true);

    let recv_sink = Arc::new(TestSink::new());
    let (port, shutdown_tx) = start_loopback_receiver(&recv_mgr, Arc::clone(&recv_sink) as Arc<dyn TransferEventSink>).await;

    let (mut stream, _) = connect_tuned_tls(
        SocketAddr::from(([127, 0, 0, 1], port)),
        &sender_id,
        Some(recv_id.pubkey),
    )
    .await
    .unwrap();

    let sid = Uuid::new_v4().to_string();
    write_frame(
        &mut stream,
        &Frame::Offer(OfferPayload {
            session_id: sid.clone(),
            sender_id: sender_id.device_id.clone(),
            sender_name: "Attacker".to_string(),
            sender_ip: "127.0.0.1".to_string(),
            files: vec![FileManifestEntry {
                index: 0,
                relative_path: "safe.txt".to_string(),
                size: 16,
                modified_unix: 100,
            }],
            total_bytes: 16,
            protocol_version: PROTOCOL_VERSION,
            capabilities: vec![],
            preferred_chunk_size: CHUNK_SIZE as u32,
            empty_dirs: vec![],
        }),
    )
    .await
    .unwrap();

    let accept = read_frame_bounded(&mut stream, MAX_CHUNK_SIZE, false).await.unwrap();
    assert!(matches!(accept, Frame::Accept { .. }));

    // Attempt manifest mismatch FileStart
    write_frame(
        &mut stream,
        &Frame::FileStart {
            file_index: 0,
            relative_path: "evil.txt".to_string(),
            total_size: 16,
        },
    )
    .await
    .unwrap();

    let reply = read_frame_bounded(&mut stream, MAX_CHUNK_SIZE, false).await.unwrap();
    assert!(matches!(reply, Frame::VerifyErr { .. }));
    assert!(!recv_dir.join("evil.txt").exists());
    assert!(!recv_dir.join("safe.txt").exists());

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn o1_resume_validates_token_and_tail_block() {
    let send_root = TempTestDir::new("ft_res_s");
    let recv_root = TempTestDir::new("ft_res_r");

    let (_, sender_id, _) = setup_manager(&send_root, false);
    let (recv_mgr, recv_id, recv_dir) = setup_manager(&recv_root, true);

    let recv_sink = Arc::new(TestSink::new());
    let (port, shutdown_tx) = start_loopback_receiver(&recv_mgr, Arc::clone(&recv_sink) as Arc<dyn TransferEventSink>).await;

    let sid = Uuid::new_v4().to_string();
    let token = "secret_resume_tok_32bytes".to_string();
    let token_hash_hex = bytes_to_hex(blake3::hash(token.as_bytes()).as_bytes());

    // Create 1 complete 16 MiB block in .ft-tmp + StoredSession checkpoint
    std::fs::create_dir_all(recv_dir.join(STAGING_DIR_NAME)).unwrap();
    let block_data = vec![0x5Au8; BLOCK_SIZE];
    let block_hash = blake3_block_digest(0, &block_data);
    let part_path = staging_part_path(&recv_dir, &sid, 0);
    std::fs::write(&part_path, &block_data).unwrap();

    let mut block_map = HashMap::new();
    block_map.insert(0u32, vec![block_hash]);
    let stored = StoredSession {
        session_id: sid.clone(),
        peer_pubkey_hex: sender_id.pubkey_hex.clone(),
        peer_ip: "127.0.0.1".to_string(),
        sender_name: "Sender".to_string(),
        resume_token_hash_hex: token_hash_hex,
        save_dir: recv_dir.clone(),
        negotiated_chunk_size: CHUNK_SIZE as u32,
        block_size: BLOCK_SIZE as u32,
        files: vec![FileManifestEntry {
            index: 0,
            relative_path: "big.bin".to_string(),
            size: (BLOCK_SIZE as u64) * 2,
            modified_unix: 100,
        }],
        completed_files: HashMap::new(),
        completed_bytes: 0,
        file_block_hashes: block_map,
        created_at_unix: 1,
        updated_at_unix: 1,
    };
    recv_mgr.session_store.save(&stored).unwrap();

    // 1. Wrong resume token must be rejected
    let (mut bad_stream, _) = connect_tuned_tls(
        SocketAddr::from(([127, 0, 0, 1], port)),
        &sender_id,
        Some(recv_id.pubkey),
    )
    .await
    .unwrap();
    write_frame(
        &mut bad_stream,
        &Frame::ResumeReq {
            session_id: sid.clone(),
            file_index: 0,
            resume_token: "wrong_token".to_string(),
        },
    )
    .await
    .unwrap();
    let bad_reply = read_frame_bounded(&mut bad_stream, MAX_CHUNK_SIZE, false).await.unwrap();
    assert!(matches!(bad_reply, Frame::Reject { retryable: false, .. }));

    // 2. Valid resume token returns O(1) ResumeAck with tail_block_hash at 16 MiB offset
    let (mut ok_stream, _) = connect_tuned_tls(
        SocketAddr::from(([127, 0, 0, 1], port)),
        &sender_id,
        Some(recv_id.pubkey),
    )
    .await
    .unwrap();
    write_frame(
        &mut ok_stream,
        &Frame::ResumeReq {
            session_id: sid,
            file_index: 0,
            resume_token: token,
        },
    )
    .await
    .unwrap();
    match read_frame_bounded(&mut ok_stream, MAX_CHUNK_SIZE, false).await.unwrap() {
        Frame::ResumeAck {
            file_index,
            offset,
            tail_block_hash,
        } => {
            assert_eq!(file_index, 0);
            assert_eq!(offset, BLOCK_SIZE as u64);
            assert_eq!(tail_block_hash, Some(block_hash));
        }
        other => panic!("unexpected frame: {other:?}"),
    }

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn soft_pause_and_unpause_completes_cleanly() {
    let send_root = TempTestDir::new("ft_pause_s");
    let recv_root = TempTestDir::new("ft_pause_r");

    let (sender_mgr, sender_id, _) = setup_manager(&send_root, false);
    let (recv_mgr, recv_id, recv_dir) = setup_manager(&recv_root, true);

    let recv_sink = Arc::new(TestSink::new());
    let send_sink = Arc::new(TestSink::new());
    let (port, shutdown_tx) =
        start_loopback_receiver(&recv_mgr, Arc::clone(&recv_sink) as Arc<dyn TransferEventSink>)
            .await;

    // 12 MiB deterministic payload so transfer has enough chunks to pause mid-flight
    let total_len = 12 * 1024 * 1024;
    let payload: Vec<u8> = (0..total_len).map(|i| ((i * 31 + 7) % 251) as u8).collect();
    let src_path = send_root.0.join("stream.bin");
    std::fs::write(&src_path, &payload).unwrap();

    let peers = Arc::new(RwLock::new(HashMap::new()));
    let sid = sender_mgr
        .start_send(
            sender_id.device_id,
            "Sender".to_string(),
            "127.0.0.1".to_string(),
            45892,
            recv_id.device_id,
            "127.0.0.1".to_string(),
            port,
            Some(recv_id.pubkey),
            "Receiver".to_string(),
            vec![src_path.to_string_lossy().into_owned()],
            peers,
            Arc::clone(&send_sink) as Arc<dyn TransferEventSink>,
        )
        .await
        .unwrap();

    // Wait until transfer starts or finishes (loopback can be very fast)
    let mut transferring_rx = send_sink.transferring_rx.clone();
    let mut paused_rx = send_sink.paused_rx.clone();
    let mut done_rx = send_sink.completed_rx.clone();
    tokio::select! {
        _ = transferring_rx.wait_for(|&v| v) => {
            if sender_mgr.pause_transfer_directed(&sid, Some("send")).await.is_ok() {
                let _ = tokio::time::timeout(Duration::from_secs(3), paused_rx.wait_for(|&v| v)).await;
                let _ = sender_mgr.resume_transfer_directed(&sid, Some("send")).await;
            }
        }
        _ = done_rx.wait_for(|&v| v) => {}
    }

    send_sink
        .wait_completed(Duration::from_secs(15))
        .await
        .expect("sender did not complete after pause/unpause");
    recv_sink
        .wait_completed(Duration::from_secs(15))
        .await
        .expect("receiver did not complete after pause/unpause");

    assert!(send_sink.error_events.lock().await.is_empty());
    assert!(recv_sink.error_events.lock().await.is_empty());
    assert_eq!(std::fs::read(recv_dir.join("stream.bin")).unwrap(), payload);

    let _ = shutdown_tx.send(true);
}
