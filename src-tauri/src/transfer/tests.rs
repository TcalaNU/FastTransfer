use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{watch, RwLock};
use uuid::Uuid;

use crate::crypto::{
    blake3_block_digest, bytes_to_hex, compute_file_block_root, device_id_from_pubkey,
    DeviceIdentity,
};
use crate::protocol::{
    read_frame_bounded, write_frame, FileManifestEntry, Frame, OfferPayload, BLOCK_SIZE,
    CHUNK_SIZE, MAX_CHUNK_SIZE, PROTOCOL_VERSION, STAGING_DIR_NAME,
};
use crate::session_store::{SessionStore, StoredSession};

use super::fs_ops::{connect_tuned_tls, create_tuned_tcp_listener, staging_part_path, tune_tcp_stream};
use super::receiver::handle_incoming_connection;
use super::{
    IncomingTextEvent, IncomingTransferRequestEvent, TransferCompletedEvent, TransferDirection,
    TransferErrorEvent, TransferEventSink, TransferManager, TransferProgressEvent, TransferStatus,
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
    completed_events: StdMutex<Vec<TransferCompletedEvent>>,
    error_events: StdMutex<Vec<TransferErrorEvent>>,
    incoming_events: StdMutex<Vec<IncomingTransferRequestEvent>>,
    progress_events: StdMutex<Vec<TransferProgressEvent>>,
    warnings: StdMutex<Vec<String>>,
    text_events: StdMutex<Vec<IncomingTextEvent>>,
    blocked_text_peers: StdMutex<HashSet<String>>,
    text_rate_limit_allow: StdMutex<bool>,
    incoming_tx: watch::Sender<bool>,
    incoming_rx: watch::Receiver<bool>,
    transferring_tx: watch::Sender<bool>,
    transferring_rx: watch::Receiver<bool>,
    paused_tx: watch::Sender<bool>,
    paused_rx: watch::Receiver<bool>,
    reconnecting_tx: watch::Sender<bool>,
    reconnecting_rx: watch::Receiver<bool>,
    cancelled_tx: watch::Sender<bool>,
    cancelled_rx: watch::Receiver<bool>,
}

impl TestSink {
    fn new() -> Self {
        let (completed_tx, completed_rx) = watch::channel(false);
        let (incoming_tx, incoming_rx) = watch::channel(false);
        let (transferring_tx, transferring_rx) = watch::channel(false);
        let (paused_tx, paused_rx) = watch::channel(false);
        let (reconnecting_tx, reconnecting_rx) = watch::channel(false);
        let (cancelled_tx, cancelled_rx) = watch::channel(false);
        Self {
            completed_tx,
            completed_rx,
            completed_events: StdMutex::new(Vec::new()),
            error_events: StdMutex::new(Vec::new()),
            incoming_events: StdMutex::new(Vec::new()),
            progress_events: StdMutex::new(Vec::new()),
            warnings: StdMutex::new(Vec::new()),
            text_events: StdMutex::new(Vec::new()),
            blocked_text_peers: StdMutex::new(HashSet::new()),
            text_rate_limit_allow: StdMutex::new(true),
            incoming_tx,
            incoming_rx,
            transferring_tx,
            transferring_rx,
            paused_tx,
            paused_rx,
            reconnecting_tx,
            reconnecting_rx,
            cancelled_tx,
            cancelled_rx,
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

    async fn wait_cancelled(&self, timeout: Duration) -> Result<(), String> {
        Self::wait_flag(&self.cancelled_rx, timeout, "cancellation").await
    }

    fn has_status(&self, status: TransferStatus) -> bool {
        self.progress_events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|evt| evt.status == status)
    }

    fn errors(&self) -> Vec<TransferErrorEvent> {
        self.error_events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn completed(&self) -> Vec<TransferCompletedEvent> {
        self.completed_events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn text_events(&self) -> Vec<IncomingTextEvent> {
        self.text_events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl TransferEventSink for TestSink {
    fn on_incoming_request(&self, event: IncomingTransferRequestEvent) {
        self.incoming_events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(event);
        let _ = self.incoming_tx.send(true);
    }

    fn on_warning(&self, message: &str) {
        self.warnings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(message.to_string());
    }

    fn on_progress(&self, event: TransferProgressEvent) {
        match event.status {
            TransferStatus::Transferring if event.bytes_transferred > 0 => {
                let _ = self.transferring_tx.send(true);
            }
            TransferStatus::Paused => {
                let _ = self.paused_tx.send(true);
            }
            TransferStatus::Reconnecting => {
                let _ = self.reconnecting_tx.send(true);
            }
            TransferStatus::Cancelled => {
                let _ = self.cancelled_tx.send(true);
            }
            _ => {}
        }
        self.progress_events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(event);
    }

    fn on_completed(&self, event: TransferCompletedEvent) {
        self.completed_events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(event);
        let _ = self.completed_tx.send(true);
    }

    fn on_error(&self, event: TransferErrorEvent) {
        self.error_events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(event);
        let _ = self.completed_tx.send(true);
    }

    fn on_text_received(&self, event: IncomingTextEvent) {
        self.text_events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(event);
    }

    fn is_text_peer_blocked(&self, peer_id: &str) -> bool {
        self.blocked_text_peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(peer_id)
    }

    fn check_and_record_text_rate(&self, _peer_id: &str) -> bool {
        *self
            .text_rate_limit_allow
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }
}

#[derive(Clone)]
enum FirstConnFault {
    Paced {
        chunk_limit: usize,
        delay: Duration,
        fast_forward: Arc<std::sync::atomic::AtomicBool>,
    },
    DropOnVerifyOk,
    DropAfterBlockCheckpoint {
        min_c2s_bytes: usize,
        session_store: Arc<SessionStore>,
        session_id_rx: watch::Receiver<Option<String>>,
    },
}

async fn start_fault_proxy(
    target_port: u16,
    first_conn_fault: FirstConnFault,
) -> (u16, watch::Sender<bool>) {
    let listener = create_tuned_tcp_listener(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let conn_counter = Arc::new(AtomicUsize::new(0));
    let target_addr = SocketAddr::from(([127, 0, 0, 1], target_port));

    tokio::spawn(async move {
        loop {
            tokio::select! {
                res = listener.accept() => {
                    let Ok((mut client, _)) = res else { continue; };
                    let Ok(mut server) = TcpStream::connect(target_addr).await else { continue; };
                    let _ = client.set_nodelay(true);
                    let _ = server.set_nodelay(true);
                    let conn_idx = conn_counter.fetch_add(1, Ordering::SeqCst);
                    let fault = first_conn_fault.clone();

                    tokio::spawn(async move {
                        if conn_idx > 0 {
                            let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                            return;
                        }
                        match fault {
                            FirstConnFault::Paced {
                                chunk_limit,
                                delay,
                                fast_forward,
                            } => {
                                relay_paced(client, server, chunk_limit, delay, fast_forward).await;
                            }
                            FirstConnFault::DropOnVerifyOk => {
                                relay_drop_on_verify_ok(client, server).await;
                            }
                            FirstConnFault::DropAfterBlockCheckpoint {
                                min_c2s_bytes,
                                session_store,
                                session_id_rx,
                            } => {
                                relay_drop_after_block_checkpoint(
                                    client,
                                    server,
                                    min_c2s_bytes,
                                    session_store,
                                    session_id_rx,
                                )
                                .await;
                            }
                        }
                    });
                }
                _ = shutdown_rx.changed() => break,
            }
        }
    });

    (proxy_port, shutdown_tx)
}

async fn relay_paced(
    client: TcpStream,
    server: TcpStream,
    chunk_limit: usize,
    delay: Duration,
    fast_forward: Arc<std::sync::atomic::AtomicBool>,
) {
    let _ = socket2::SockRef::from(&client).set_recv_buffer_size(64 * 1024);
    let _ = socket2::SockRef::from(&server).set_send_buffer_size(64 * 1024);
    let (mut c_read, mut c_write) = client.into_split();
    let (mut s_read, mut s_write) = server.into_split();

    let s2c = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut s_read, &mut c_write).await;
        let _ = c_write.shutdown().await;
    });

    let c2s = tokio::spawn(async move {
        let mut buf = vec![0u8; chunk_limit.max(1024)];
        let mut ff_buf = vec![0u8; 64 * 1024];
        loop {
            let read_slice = if fast_forward.load(Ordering::Relaxed) {
                &mut ff_buf[..]
            } else {
                &mut buf[..]
            };
            match c_read.read(read_slice).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if s_write.write_all(&read_slice[..n]).await.is_err() {
                        break;
                    }
                    if !fast_forward.load(Ordering::Relaxed) {
                        tokio::time::sleep(delay).await;
                    }
                }
            }
        }
        let _ = s_write.shutdown().await;
    });

    let _ = tokio::join!(c2s, s2c);
}

async fn relay_drop_on_verify_ok(client: TcpStream, server: TcpStream) {
    let (mut c_read, mut c_write) = client.into_split();
    let (mut s_read, mut s_write) = server.into_split();
    let (drop_tx, mut drop_rx) = watch::channel(false);

    let c2s = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            tokio::select! {
                _ = drop_rx.changed() => break,
                res = c_read.read(&mut buf) => {
                    match res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s_write.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        }
        let _ = s_write.shutdown().await;
    });

    let s2c = tokio::spawn(async move {
        let mut pending = Vec::<u8>::with_capacity(64 * 1024);
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match s_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    pending.extend_from_slice(&buf[..n]);
                    let mut consumed = 0usize;
                    let mut drop_now = false;
                    while pending.len().saturating_sub(consumed) >= 5 {
                        let hdr = &pending[consumed..consumed + 5];
                        let rec_type = hdr[0];
                        let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                        if pending.len() - consumed < 5 + rec_len {
                            break;
                        }
                        // TLS 1.3 Application Data record carrying Frame::VerifyOk
                        // (9B FTV3 header + 4B u32 index + 1B inner type + 16B AEAD tag = 30B).
                        if rec_type == 0x17 && rec_len == 30 {
                            drop_now = true;
                            break;
                        }
                        let end = consumed + 5 + rec_len;
                        if c_write.write_all(&pending[consumed..end]).await.is_err() {
                            drop_now = true;
                            break;
                        }
                        consumed = end;
                    }
                    if drop_now {
                        let _ = drop_tx.send(true);
                        break;
                    }
                    if consumed > 0 {
                        pending.drain(..consumed);
                    }
                }
            }
        }
    });

    let _ = tokio::join!(c2s, s2c);
}

async fn relay_drop_after_block_checkpoint(
    client: TcpStream,
    server: TcpStream,
    min_c2s_bytes: usize,
    session_store: Arc<SessionStore>,
    mut session_id_rx: watch::Receiver<Option<String>>,
) {
    let (mut c_read, mut c_write) = client.into_split();
    let (mut s_read, mut s_write) = server.into_split();
    let (drop_tx, mut drop_rx) = watch::channel(false);

    let s2c = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            tokio::select! {
                _ = drop_rx.changed() => break,
                res = s_read.read(&mut buf) => {
                    match res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if c_write.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    });

    let c2s = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        let mut total_c2s = 0usize;
        loop {
            match c_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if s_write.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    total_c2s = total_c2s.saturating_add(n);
                    if total_c2s >= min_c2s_bytes {
                        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                        loop {
                            let sid_opt = session_id_rx.borrow_and_update().clone();
                            if let Some(sid) = sid_opt {
                                if let Ok(Some(stored)) = session_store.load_async(&sid).await {
                                    if stored
                                        .file_block_hashes
                                        .get(&0)
                                        .is_some_and(|blocks| !blocks.is_empty())
                                    {
                                        break;
                                    }
                                }
                            }
                            if tokio::time::Instant::now() >= deadline {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                        break;
                    }
                }
            }
        }
        let _ = drop_tx.send(true);
    });

    let _ = tokio::join!(c2s, s2c);
}

fn deterministic_payload(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(31).wrapping_add(7)) % 251) as u8)
        .collect()
}

fn compute_expected_block_root(data: &[u8]) -> [u8; 32] {
    let mut hashes = Vec::new();
    for (idx, chunk) in data.chunks(BLOCK_SIZE).enumerate() {
        hashes.push(blake3_block_digest(idx as u64, chunk));
    }
    compute_file_block_root(data.len() as u64, BLOCK_SIZE as u32, &hashes)
}

async fn wait_for_manager_idle(mgr: &TransferManager, timeout: Duration) {
    let deadline = tokio::time::Instant::now() + timeout;
    while mgr.active_tasks.load(Ordering::SeqCst) > 0 {
        let notified = mgr.idle_notify.notified();
        if mgr.active_tasks.load(Ordering::SeqCst) == 0 {
            break;
        }
        if tokio::time::timeout_at(deadline, notified).await.is_err() {
            break;
        }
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
                        let active_guard = m.acquire_active_task();
                        tokio::spawn(async move {
                            let _active_guard = active_guard;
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
            recv_id.pubkey,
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

    assert!(send_sink.errors().is_empty());
    assert!(recv_sink.errors().is_empty());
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
            recv_id.pubkey,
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
    let incoming_sid = recv_sink
        .incoming_events
        .lock()
        .unwrap_or_else(|e| e.into_inner())[0]
        .session_id
        .clone();
    recv_mgr.reject_transfer(&incoming_sid).await.unwrap();

    send_sink
        .wait_completed(Duration::from_secs(5))
        .await
        .unwrap();

    let errs = send_sink.errors();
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

    let mut stream = connect_tuned_tls(
        SocketAddr::from(([127, 0, 0, 1], port)),
        &sender_id,
        recv_id.pubkey,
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
    recv_mgr.session_store.save_async(stored).await.unwrap();

    // 1. Wrong resume token must be rejected
    let mut bad_stream = connect_tuned_tls(
        SocketAddr::from(([127, 0, 0, 1], port)),
        &sender_id,
        recv_id.pubkey,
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
    let mut ok_stream = connect_tuned_tls(
        SocketAddr::from(([127, 0, 0, 1], port)),
        &sender_id,
        recv_id.pubkey,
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
async fn soft_pause_and_unpause_asserts_paused_observed() {
    let send_root = TempTestDir::new("ft_pause_s");
    let recv_root = TempTestDir::new("ft_pause_r");

    let (sender_mgr, sender_id, _) = setup_manager(&send_root, false);
    let (recv_mgr, recv_id, recv_dir) = setup_manager(&recv_root, true);

    let recv_sink = Arc::new(TestSink::new());
    let send_sink = Arc::new(TestSink::new());
    let (recv_port, shutdown_rx) =
        start_loopback_receiver(&recv_mgr, Arc::clone(&recv_sink) as Arc<dyn TransferEventSink>)
            .await;
    let fast_forward = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (proxy_port, proxy_shutdown_tx) = start_fault_proxy(
        recv_port,
        FirstConnFault::Paced {
            chunk_limit: 128 * 1024,
            delay: Duration::from_millis(12),
            fast_forward: Arc::clone(&fast_forward),
        },
    )
    .await;

    // 32 MiB far exceeds loopback TCP kernel buffers, guaranteeing sender backpressure
    // and Transferring progress emission while most of the file remains unsent.
    let payload = deterministic_payload(32 * 1024 * 1024);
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
            proxy_port,
            recv_id.pubkey,
            "Receiver".to_string(),
            vec![src_path.to_string_lossy().into_owned()],
            peers,
            Arc::clone(&send_sink) as Arc<dyn TransferEventSink>,
        )
        .await
        .unwrap();

    TestSink::wait_flag(&send_sink.transferring_rx, Duration::from_secs(5), "transferring")
        .await
        .unwrap();

    sender_mgr
        .pause_transfer_directed(&sid, Some("send"))
        .await
        .expect("pause_transfer_directed must succeed mid-transfer");

    TestSink::wait_flag(&send_sink.paused_rx, Duration::from_secs(5), "sender paused")
        .await
        .expect("TransferStatus::Paused must be observed on sender");
    TestSink::wait_flag(&recv_sink.paused_rx, Duration::from_secs(5), "receiver paused")
        .await
        .expect("TransferStatus::Paused must be observed on receiver");

    assert!(send_sink.has_status(TransferStatus::Paused));
    assert!(recv_sink.has_status(TransferStatus::Paused));
    assert!(
        !*send_sink.completed_rx.borrow(),
        "transfer must still be paused before resume"
    );

    tokio::time::sleep(Duration::from_millis(100)).await;
    fast_forward.store(true, Ordering::Relaxed);
    sender_mgr
        .resume_transfer_directed(&sid, Some("send"))
        .await
        .expect("resume_transfer_directed must succeed");

    send_sink
        .wait_completed(Duration::from_secs(15))
        .await
        .expect("sender did not complete after unpause");
    recv_sink
        .wait_completed(Duration::from_secs(15))
        .await
        .expect("receiver did not complete after unpause");

    assert!(send_sink.errors().is_empty());
    assert!(recv_sink.errors().is_empty());
    assert_eq!(send_sink.completed().len(), 1);
    assert_eq!(recv_sink.completed().len(), 1);
    assert_eq!(std::fs::read(recv_dir.join("stream.bin")).unwrap(), payload);

    let _ = proxy_shutdown_tx.send(true);
    let _ = shutdown_rx.send(true);
}

#[tokio::test]
async fn lost_verify_ok_after_file_end_small_file_recovers_via_reconnect() {
    let send_root = TempTestDir::new("ft_vok_small_s");
    let recv_root = TempTestDir::new("ft_vok_small_r");

    let (sender_mgr, sender_id, _) = setup_manager(&send_root, false);
    let (recv_mgr, recv_id, recv_dir) = setup_manager(&recv_root, true);

    let recv_sink = Arc::new(TestSink::new());
    let send_sink = Arc::new(TestSink::new());
    let (recv_port, shutdown_rx) =
        start_loopback_receiver(&recv_mgr, Arc::clone(&recv_sink) as Arc<dyn TransferEventSink>)
            .await;
    let (proxy_port, proxy_shutdown_tx) =
        start_fault_proxy(recv_port, FirstConnFault::DropOnVerifyOk).await;

    let payload = deterministic_payload(512 * 1024 + 137);
    let src_path = send_root.0.join("small.bin");
    std::fs::write(&src_path, &payload).unwrap();

    let peers = Arc::new(RwLock::new(HashMap::new()));
    let _sid = sender_mgr
        .start_send(
            sender_id.device_id,
            "Sender".to_string(),
            "127.0.0.1".to_string(),
            45893,
            recv_id.device_id,
            "127.0.0.1".to_string(),
            proxy_port,
            recv_id.pubkey,
            "Receiver".to_string(),
            vec![src_path.to_string_lossy().into_owned()],
            peers,
            Arc::clone(&send_sink) as Arc<dyn TransferEventSink>,
        )
        .await
        .unwrap();

    TestSink::wait_flag(
        &send_sink.reconnecting_rx,
        Duration::from_secs(10),
        "sender reconnecting after dropped VerifyOk",
    )
    .await
    .unwrap();

    send_sink
        .wait_completed(Duration::from_secs(15))
        .await
        .expect("sender did not recover from lost VerifyOk (< 16 MiB)");
    recv_sink
        .wait_completed(Duration::from_secs(15))
        .await
        .expect("receiver did not complete (< 16 MiB)");

    assert!(send_sink.errors().is_empty());
    assert!(recv_sink.errors().is_empty());
    assert_eq!(send_sink.completed().len(), 1);
    assert_eq!(recv_sink.completed().len(), 1);
    assert!(!recv_dir.join("small (1).bin").exists());
    let received = std::fs::read(recv_dir.join("small.bin")).unwrap();
    assert_eq!(received, payload);
    assert_eq!(
        compute_expected_block_root(&received),
        compute_expected_block_root(&payload)
    );

    let _ = proxy_shutdown_tx.send(true);
    let _ = shutdown_rx.send(true);
}

#[tokio::test]
async fn lost_verify_ok_after_file_end_large_and_multifile_recovers_via_reconnect() {
    // Part 1: single >= 16 MiB file hits RecentlyCompletedSession after VerifyOk drop
    {
        let send_root = TempTestDir::new("ft_vok_lg_s");
        let recv_root = TempTestDir::new("ft_vok_lg_r");

        let (sender_mgr, sender_id, _) = setup_manager(&send_root, false);
        let (recv_mgr, recv_id, recv_dir) = setup_manager(&recv_root, true);

        let recv_sink = Arc::new(TestSink::new());
        let send_sink = Arc::new(TestSink::new());
        let (recv_port, shutdown_rx) = start_loopback_receiver(
            &recv_mgr,
            Arc::clone(&recv_sink) as Arc<dyn TransferEventSink>,
        )
        .await;
        let (proxy_port, proxy_shutdown_tx) =
            start_fault_proxy(recv_port, FirstConnFault::DropOnVerifyOk).await;

        let payload = deterministic_payload(17 * 1024 * 1024 + 333);
        let src_path = send_root.0.join("large_single.bin");
        std::fs::write(&src_path, &payload).unwrap();

        let peers = Arc::new(RwLock::new(HashMap::new()));
        let _sid = sender_mgr
            .start_send(
                sender_id.device_id,
                "Sender".to_string(),
                "127.0.0.1".to_string(),
                45894,
                recv_id.device_id,
                "127.0.0.1".to_string(),
                proxy_port,
                recv_id.pubkey,
                "Receiver".to_string(),
                vec![src_path.to_string_lossy().into_owned()],
                peers,
                Arc::clone(&send_sink) as Arc<dyn TransferEventSink>,
            )
            .await
            .unwrap();

        TestSink::wait_flag(
            &send_sink.reconnecting_rx,
            Duration::from_secs(10),
            "sender reconnecting on >= 16 MiB single file",
        )
        .await
        .unwrap();

        send_sink
            .wait_completed(Duration::from_secs(15))
            .await
            .expect("sender did not recover from lost VerifyOk (>= 16 MiB)");
        recv_sink
            .wait_completed(Duration::from_secs(15))
            .await
            .expect("receiver did not complete (>= 16 MiB)");

        assert!(send_sink.errors().is_empty());
        assert!(recv_sink.errors().is_empty());
        assert!(!recv_dir.join("large_single (1).bin").exists());
        let received = std::fs::read(recv_dir.join("large_single.bin")).unwrap();
        assert_eq!(received, payload);
        assert_eq!(
            compute_expected_block_root(&received),
            compute_expected_block_root(&payload)
        );

        let _ = proxy_shutdown_tx.send(true);
        let _ = shutdown_rx.send(true);
    }

    // Part 2: multi-file (>= 16 MiB file 0 + < 16 MiB file 1) hits ActiveReceiveFile::AlreadyCompleted
    {
        let send_root = TempTestDir::new("ft_vok_mf_s");
        let recv_root = TempTestDir::new("ft_vok_mf_r");

        let (sender_mgr, sender_id, _) = setup_manager(&send_root, false);
        let (recv_mgr, recv_id, recv_dir) = setup_manager(&recv_root, true);

        let recv_sink = Arc::new(TestSink::new());
        let send_sink = Arc::new(TestSink::new());
        let (recv_port, shutdown_rx) = start_loopback_receiver(
            &recv_mgr,
            Arc::clone(&recv_sink) as Arc<dyn TransferEventSink>,
        )
        .await;
        let (proxy_port, proxy_shutdown_tx) =
            start_fault_proxy(recv_port, FirstConnFault::DropOnVerifyOk).await;

        let bundle = send_root.0.join("bundle");
        std::fs::create_dir_all(&bundle).unwrap();
        let big_payload = deterministic_payload(17 * 1024 * 1024 + 99);
        let small_payload = deterministic_payload(256 * 1024 + 19);
        std::fs::write(bundle.join("a_big.bin"), &big_payload).unwrap();
        std::fs::write(bundle.join("b_small.bin"), &small_payload).unwrap();

        let peers = Arc::new(RwLock::new(HashMap::new()));
        let _sid = sender_mgr
            .start_send(
                sender_id.device_id,
                "Sender".to_string(),
                "127.0.0.1".to_string(),
                45895,
                recv_id.device_id,
                "127.0.0.1".to_string(),
                proxy_port,
                recv_id.pubkey,
                "Receiver".to_string(),
                vec![bundle.to_string_lossy().into_owned()],
                peers,
                Arc::clone(&send_sink) as Arc<dyn TransferEventSink>,
            )
            .await
            .unwrap();

        TestSink::wait_flag(
            &send_sink.reconnecting_rx,
            Duration::from_secs(10),
            "sender reconnecting on multi-file VerifyOk drop",
        )
        .await
        .unwrap();

        send_sink
            .wait_completed(Duration::from_secs(15))
            .await
            .expect("sender did not complete multi-file VerifyOk recovery");
        recv_sink
            .wait_completed(Duration::from_secs(15))
            .await
            .expect("receiver did not complete multi-file VerifyOk recovery");

        assert!(send_sink.errors().is_empty());
        assert!(recv_sink.errors().is_empty());
        assert_eq!(send_sink.completed().len(), 1);
        assert_eq!(recv_sink.completed().len(), 1);
        assert!(!recv_dir.join("bundle").join("a_big (1).bin").exists());
        assert!(!recv_dir.join("bundle").join("b_small (1).bin").exists());
        assert_eq!(
            std::fs::read(recv_dir.join("bundle").join("a_big.bin")).unwrap(),
            big_payload
        );
        assert_eq!(
            std::fs::read(recv_dir.join("bundle").join("b_small.bin")).unwrap(),
            small_payload
        );

        let _ = proxy_shutdown_tx.send(true);
        let _ = shutdown_rx.send(true);
    }
}

#[tokio::test]
async fn mid_stream_multi_block_disconnect_and_full_resume() {
    let send_root = TempTestDir::new("ft_mid_resume_s");
    let recv_root = TempTestDir::new("ft_mid_resume_r");

    let (sender_mgr, sender_id, _) = setup_manager(&send_root, false);
    let (recv_mgr, recv_id, recv_dir) = setup_manager(&recv_root, true);

    let recv_sink = Arc::new(TestSink::new());
    let send_sink = Arc::new(TestSink::new());
    let (recv_port, shutdown_rx) =
        start_loopback_receiver(&recv_mgr, Arc::clone(&recv_sink) as Arc<dyn TransferEventSink>)
            .await;

    let (sid_tx, sid_rx) = watch::channel(None);
    let (proxy_port, proxy_shutdown_tx) = start_fault_proxy(
        recv_port,
        FirstConnFault::DropAfterBlockCheckpoint {
            min_c2s_bytes: 17 * 1024 * 1024,
            session_store: Arc::clone(&recv_mgr.session_store),
            session_id_rx: sid_rx,
        },
    )
    .await;

    // 24 MiB payload crosses the 16 MiB BLOCK_SIZE boundary with 8 MiB left to resume.
    let payload = deterministic_payload(24 * 1024 * 1024);
    let src_path = send_root.0.join("multi_block.bin");
    std::fs::write(&src_path, &payload).unwrap();

    let peers = Arc::new(RwLock::new(HashMap::new()));
    let sid = sender_mgr
        .start_send(
            sender_id.device_id,
            "Sender".to_string(),
            "127.0.0.1".to_string(),
            45896,
            recv_id.device_id,
            "127.0.0.1".to_string(),
            proxy_port,
            recv_id.pubkey,
            "Receiver".to_string(),
            vec![src_path.to_string_lossy().into_owned()],
            peers,
            Arc::clone(&send_sink) as Arc<dyn TransferEventSink>,
        )
        .await
        .unwrap();
    let _ = sid_tx.send(Some(sid.clone()));

    TestSink::wait_flag(
        &send_sink.reconnecting_rx,
        Duration::from_secs(10),
        "sender reconnecting after mid-stream block checkpoint drop",
    )
    .await
    .unwrap();

    send_sink
        .wait_completed(Duration::from_secs(15))
        .await
        .expect("sender did not finish after mid-stream resume");
    recv_sink
        .wait_completed(Duration::from_secs(15))
        .await
        .expect("receiver did not finish after mid-stream resume");

    assert!(send_sink.errors().is_empty());
    assert!(recv_sink.errors().is_empty());
    assert!(!staging_part_path(&recv_dir, &sid, 0).exists());

    let received = std::fs::read(recv_dir.join("multi_block.bin")).unwrap();
    assert_eq!(received.len(), payload.len());
    assert_eq!(received, payload);
    assert_eq!(blake3::hash(&received), blake3::hash(&payload));
    assert_eq!(
        compute_expected_block_root(&received),
        compute_expected_block_root(&payload)
    );

    let _ = proxy_shutdown_tx.send(true);
    let _ = shutdown_rx.send(true);
}

#[tokio::test]
async fn cancel_cleanup_removes_part_and_frees_controls_and_sessions() {
    let send_root = TempTestDir::new("ft_cancel_s");
    let recv_root = TempTestDir::new("ft_cancel_r");

    let (sender_mgr, sender_id, _) = setup_manager(&send_root, false);
    let (recv_mgr, recv_id, recv_dir) = setup_manager(&recv_root, true);

    let recv_sink = Arc::new(TestSink::new());
    let send_sink = Arc::new(TestSink::new());
    let (recv_port, shutdown_rx) =
        start_loopback_receiver(&recv_mgr, Arc::clone(&recv_sink) as Arc<dyn TransferEventSink>)
            .await;
    let (proxy_port, proxy_shutdown_tx) = start_fault_proxy(
        recv_port,
        FirstConnFault::Paced {
            chunk_limit: 128 * 1024,
            delay: Duration::from_millis(12),
            fast_forward: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        },
    )
    .await;

    let payload = deterministic_payload(12 * 1024 * 1024);
    let src_path = send_root.0.join("cancel_me.bin");
    std::fs::write(&src_path, &payload).unwrap();

    let peers = Arc::new(RwLock::new(HashMap::new()));
    let sid = sender_mgr
        .start_send(
            sender_id.device_id,
            "Sender".to_string(),
            "127.0.0.1".to_string(),
            45897,
            recv_id.device_id,
            "127.0.0.1".to_string(),
            proxy_port,
            recv_id.pubkey,
            "Receiver".to_string(),
            vec![src_path.to_string_lossy().into_owned()],
            peers,
            Arc::clone(&send_sink) as Arc<dyn TransferEventSink>,
        )
        .await
        .unwrap();

    TestSink::wait_flag(
        &recv_sink.transferring_rx,
        Duration::from_secs(5),
        "receiver actively receiving before cancel",
    )
    .await
    .unwrap();

    let part_path = staging_part_path(&recv_dir, &sid, 0);
    assert!(part_path.exists(), "staging .part file should exist mid-transfer");
    assert!(recv_mgr.receive_sessions.read().await.contains_key(&sid));
    assert!(recv_mgr
        .controls
        .read()
        .await
        .contains_key(&(sid.clone(), TransferDirection::Receive)));
    assert!(sender_mgr
        .controls
        .read()
        .await
        .contains_key(&(sid.clone(), TransferDirection::Send)));

    recv_mgr
        .cancel_transfer_directed(&sid, Some("receive"))
        .await
        .expect("cancel_transfer_directed should succeed");

    recv_sink
        .wait_cancelled(Duration::from_secs(5))
        .await
        .expect("receiver did not emit Cancelled");
    send_sink
        .wait_cancelled(Duration::from_secs(5))
        .await
        .expect("sender did not emit Cancelled");

    wait_for_manager_idle(&recv_mgr, Duration::from_secs(3)).await;
    wait_for_manager_idle(&sender_mgr, Duration::from_secs(3)).await;

    assert!(
        !part_path.exists(),
        "staging .part file must be deleted after cancel"
    );
    assert!(
        !recv_dir.join("cancel_me.bin").exists(),
        "final file must not exist after cancel"
    );
    assert!(
        recv_mgr.receive_sessions.read().await.is_empty(),
        "receive_sessions must be cleaned up after cancel"
    );
    assert!(
        recv_mgr.controls.read().await.is_empty(),
        "receiver controls must be cleaned up after cancel"
    );
    assert!(
        sender_mgr.controls.read().await.is_empty(),
        "sender controls must be cleaned up after cancel"
    );
    assert!(
        recv_mgr
            .session_store
            .load_async(&sid)
            .await
            .unwrap()
            .is_none(),
        "session_store entry must be deleted after cancel"
    );

    let _ = proxy_shutdown_tx.send(true);
    let _ = shutdown_rx.send(true);
}

#[tokio::test]
async fn text_message_mtls_roundtrip_block_and_rate_limit() {
    let send_root = TempTestDir::new("ft_text_s");
    let recv_root = TempTestDir::new("ft_text_r");

    let (sender_mgr, send_id, _) = setup_manager(&send_root, false);
    let (recv_mgr, recv_id, _) = setup_manager(&recv_root, true);

    let recv_sink = Arc::new(TestSink::new());
    let (port, shutdown_tx) =
        start_loopback_receiver(&recv_mgr, Arc::clone(&recv_sink) as Arc<dyn TransferEventSink>)
            .await;

    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let expected_sender_id = device_id_from_pubkey(&send_id.pubkey);

    // 1. Happy path: mTLS text delivery succeeds and preserves allowed whitespace/punctuation
    sender_mgr
        .send_text_message(
            recv_id.pubkey,
            loopback,
            port,
            "Sender".to_string(),
            "msg-1".to_string(),
            "Halo\nBaris\t2 <ok>".to_string(),
            1_700_000_001,
        )
        .await
        .expect("happy-path send_text_message should succeed");

    let events = recv_sink.text_events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].message_id, "msg-1");
    assert_eq!(events[0].sender_id, expected_sender_id);
    assert_eq!(events[0].sender_name, "Sender");
    assert_eq!(events[0].text, "Halo\nBaris\t2 <ok>");
    assert_eq!(events[0].sent_at_unix, 1_700_000_001);

    // 2. Blocked peer: rejected cleanly and no event emitted
    recv_sink
        .blocked_text_peers
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(expected_sender_id.clone());

    let blocked_err = sender_mgr
        .send_text_message(
            recv_id.pubkey,
            loopback,
            port,
            "Sender".to_string(),
            "msg-2".to_string(),
            "Pesan terblokir".to_string(),
            1_700_000_002,
        )
        .await
        .expect_err("blocked peer must be rejected");
    assert!(
        blocked_err.contains("diblokir"),
        "expected friendly blocked error, got: {blocked_err}"
    );
    assert_eq!(recv_sink.text_events().len(), 1);

    // 3. Rate limit: unblock peer, disallow rate-limit check, assert friendly rejection
    recv_sink
        .blocked_text_peers
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&expected_sender_id);
    *recv_sink
        .text_rate_limit_allow
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = false;

    let rate_err = sender_mgr
        .send_text_message(
            recv_id.pubkey,
            loopback,
            port,
            "Sender".to_string(),
            "msg-3".to_string(),
            "Pesan kena limit".to_string(),
            1_700_000_003,
        )
        .await
        .expect_err("rate-limited peer must be rejected");
    assert!(
        rate_err.contains("Terlalu banyak"),
        "expected friendly rate-limit error, got: {rate_err}"
    );
    assert_eq!(recv_sink.text_events().len(), 1);

    // 4. MITM / wrong pubkey: fails at mTLS handshake without delivering message
    *recv_sink
        .text_rate_limit_allow
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = true;

    let mitm_err = sender_mgr
        .send_text_message(
            [0xAA; 32],
            loopback,
            port,
            "Sender".to_string(),
            "msg-4".to_string(),
            "Pesan MITM".to_string(),
            1_700_000_004,
        )
        .await
        .expect_err("mismatched pubkey must fail mTLS handshake");
    assert!(!mitm_err.is_empty());
    assert_eq!(recv_sink.text_events().len(), 1);

    let _ = shutdown_tx.send(true);
}
