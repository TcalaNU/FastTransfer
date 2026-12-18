//! Socket tuning, Windows-safe filesystem helpers, and 2-level BLAKE3 block hashing.
//!
//! FastTransfer v3 — by TcalaNU (https://github.com/TcalaNU)

use std::collections::HashSet;
use std::io::SeekFrom;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, TcpKeepalive, Type};
use tokio::fs::{File, OpenOptions};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_rustls::TlsStream;
use uuid::Uuid;
use walkdir::WalkDir;

use crate::crypto::{
    compute_file_block_root, extract_ed25519_pubkey_from_cert, new_block_hasher, tls_server_name,
    DeviceIdentity,
};
use crate::protocol::{
    sanitize_relative_path, FileManifestEntry, BLOCK_SIZE, MAX_OFFER_FRAME_PAYLOAD,
    SOCKET_BUFFER_SIZE, STAGING_DIR_NAME,
};

use super::MAX_OFFER_FILES;

const MAX_OFFER_ESTIMATED_JSON_BYTES: usize = MAX_OFFER_FRAME_PAYLOAD - 200 * 1024;

#[cfg(windows)]
fn set_windows_exclusive_addr_tcp(socket: &Socket) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{setsockopt, SOL_SOCKET, SO_EXCLUSIVEADDRUSE};
    let val: i32 = 1;
    // SAFETY: valid TCP socket handle and pointer to stack-allocated i32 option value.
    let rc = unsafe {
        setsockopt(
            socket.as_raw_socket() as _,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            (&val as *const i32).cast::<u8>(),
            std::mem::size_of::<i32>() as i32,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

pub fn create_tuned_tcp_listener(bind_addr: SocketAddr) -> std::io::Result<TcpListener> {
    let domain = if bind_addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    #[cfg(windows)]
    let _ = set_windows_exclusive_addr_tcp(&socket);
    let _ = socket.set_tcp_nodelay(true);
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
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(10))
        .with_interval(Duration::from_secs(3));
    let _ = sock_ref.set_tcp_keepalive(&keepalive);
}

pub async fn connect_tuned_tcp(target_addr: SocketAddr) -> std::io::Result<TcpStream> {
    let sock = if target_addr.is_ipv6() {
        TcpSocket::new_v6()?
    } else {
        TcpSocket::new_v4()?
    };
    let _ = sock.set_nodelay(true);
    let _ = sock.set_send_buffer_size(SOCKET_BUFFER_SIZE as u32);
    let _ = sock.set_recv_buffer_size(SOCKET_BUFFER_SIZE as u32);
    let stream = sock.connect(target_addr).await?;
    tune_tcp_stream(&stream);
    Ok(stream)
}

pub(super) async fn connect_tuned_tls(
    target_addr: SocketAddr,
    identity: &DeviceIdentity,
    expected_pubkey: Option<[u8; 32]>,
) -> Result<(TlsStream<TcpStream>, [u8; 32]), String> {
    let tcp = connect_tuned_tcp(target_addr)
        .await
        .map_err(|e| format!("TCP connect failed: {e}"))?;
    let connector = identity.build_tls_connector(expected_pubkey)?;
    let tls = connector
        .connect(tls_server_name(), tcp)
        .await
        .map_err(|e| format!("TLS 1.3 handshake failed: {e}"))?;
    let peer_pk = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .ok_or_else(|| "Peer did not present an identity certificate".to_string())
        .and_then(extract_ed25519_pubkey_from_cert)?;
    Ok((TlsStream::from(tls), peer_pk))
}

/// Incrementally hashes streamed bytes into 16 MiB block digests + final 2-level Block-Root.
pub(super) struct BlockDigestAccumulator {
    block_index: u64,
    bytes_in_block: usize,
    hasher: blake3::Hasher,
    completed_blocks: Vec<[u8; 32]>,
}

impl BlockDigestAccumulator {
    pub(super) fn new() -> Self {
        Self::from_prefix(Vec::new())
    }

    pub(super) fn from_prefix(completed_blocks: Vec<[u8; 32]>) -> Self {
        let block_index = completed_blocks.len() as u64;
        Self {
            block_index,
            bytes_in_block: 0,
            hasher: new_block_hasher(block_index),
            completed_blocks,
        }
    }

    pub(super) fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let space = BLOCK_SIZE - self.bytes_in_block;
            let take = data.len().min(space);
            self.hasher.update(&data[..take]);
            self.bytes_in_block += take;
            if self.bytes_in_block == BLOCK_SIZE {
                self.completed_blocks.push(*self.hasher.finalize().as_bytes());
                self.block_index += 1;
                self.bytes_in_block = 0;
                self.hasher = new_block_hasher(self.block_index);
            }
            data = &data[take..];
        }
    }

    pub(super) fn completed_count(&self) -> usize {
        self.completed_blocks.len()
    }

    pub(super) fn completed_blocks_snapshot(&self) -> Vec<[u8; 32]> {
        self.completed_blocks.clone()
    }

    pub(super) fn finalize_root(mut self, file_size: u64) -> [u8; 32] {
        if self.bytes_in_block > 0 {
            self.completed_blocks.push(*self.hasher.finalize().as_bytes());
        }
        compute_file_block_root(file_size, BLOCK_SIZE as u32, &self.completed_blocks)
    }
}

pub(super) fn hash_single_block_sync(
    part_path: &Path,
    block_index: u64,
    cancelled: &AtomicBool,
) -> std::io::Result<[u8; 32]> {
    use std::io::Read;
    if cancelled.load(Ordering::Relaxed) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "resume cancelled",
        ));
    }
    let mut f = std::fs::File::open(part_path)?;
    std::io::Seek::seek(&mut f, SeekFrom::Start(block_index * BLOCK_SIZE as u64))?;
    let mut hasher = new_block_hasher(block_index);
    let mut remaining = BLOCK_SIZE;
    let mut buf = vec![0u8; 256 * 1024];
    while remaining > 0 {
        if cancelled.load(Ordering::Relaxed) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "resume cancelled",
            ));
        }
        let to_read = remaining.min(buf.len());
        let n = f.read(&mut buf[..to_read])?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unexpected EOF verifying tail block",
            ));
        }
        hasher.update(&buf[..n]);
        remaining -= n;
    }
    Ok(*hasher.finalize().as_bytes())
}

pub(super) fn to_long_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let raw = path.to_string_lossy();
        if raw.starts_with(r"\\?\") {
            return path.to_path_buf();
        }
        let abs = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|c| c.join(path))
                .unwrap_or_else(|_| path.to_path_buf())
        };
        let normalized: PathBuf = abs.components().collect();
        let s = normalized.to_string_lossy();
        if let Some(unc_rest) = s.strip_prefix(r"\\") {
            PathBuf::from(format!(r"\\?\UNC\{unc_rest}"))
        } else {
            PathBuf::from(format!(r"\\?\{s}"))
        }
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

pub(super) fn is_windows_reparse_or_symlink(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

pub(super) fn verify_no_symlink_under(base: &Path, target: &Path) -> Result<(), String> {
    let base_long = to_long_path(base);
    let base_meta = std::fs::symlink_metadata(&base_long)
        .map_err(|e| format!("Failed to inspect receive dir '{}': {e}", base.display()))?;
    if !base_meta.is_dir() || is_windows_reparse_or_symlink(&base_meta) {
        return Err(format!(
            "Receive directory '{}' cannot be a symlink or reparse point",
            base.display()
        ));
    }

    let rel = target
        .strip_prefix(base)
        .map_err(|_| "Target path escapes receive directory".to_string())?;
    let mut cur = base.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        let cur_long = to_long_path(&cur);
        match std::fs::symlink_metadata(&cur_long) {
            Ok(meta) => {
                if is_windows_reparse_or_symlink(&meta) {
                    return Err(format!(
                        "Refusing to traverse symlink or junction at '{}'",
                        cur.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => {
                return Err(format!("Failed checking path component '{}': {e}", cur.display()));
            }
        }
    }
    Ok(())
}

pub(super) fn staging_part_path(save_dir: &Path, session_id: &str, file_index: u32) -> PathBuf {
    let short_sid: String = session_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(12)
        .collect();
    to_long_path(
        &save_dir
            .join(STAGING_DIR_NAME)
            .join(format!("{short_sid}_{file_index}.part")),
    )
}

pub(super) async fn ensure_staging_dir(save_dir: &Path) -> Result<PathBuf, String> {
    let save_clone = save_dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let dir = save_clone.join(STAGING_DIR_NAME);
        verify_no_symlink_under(&save_clone, &dir)?;
        let dir_long = to_long_path(&dir);
        std::fs::create_dir_all(&dir_long)
            .map_err(|e| format!("Failed to create staging dir '{}': {e}", dir.display()))?;
        verify_no_symlink_under(&save_clone, &dir)?;
        Ok(dir_long)
    })
    .await
    .map_err(|e| format!("Staging task panicked: {e}"))?
}

pub(super) async fn open_part_file_new(part_path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    #[cfg(windows)]
    {
        // FILE_SHARE_READ (1): allow AV/indexer read-only access, block concurrent write/delete.
        opts.share_mode(1);
    }
    opts.open(to_long_path(part_path)).await
}

pub(super) async fn open_part_file_existing(part_path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(false);
    #[cfg(windows)]
    {
        opts.share_mode(1);
    }
    opts.open(to_long_path(part_path)).await
}

pub(super) async fn remove_file_with_retry(path: &Path) {
    let long = to_long_path(path);
    for delay_ms in [0u64, 50, 100, 200, 350] {
        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
        match tokio::fs::remove_file(&long).await {
            Ok(()) => return,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) if matches!(e.raw_os_error(), Some(5) | Some(32)) => continue,
            Err(_) => return,
        }
    }
}

#[cfg(windows)]
fn move_file_non_replacing_sync(src: &Path, dst: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::MoveFileExW;

    let src_long = to_long_path(src);
    let dst_long = to_long_path(dst);
    let src_w: Vec<u16> = src_long.as_os_str().encode_wide().chain(Some(0)).collect();
    let dst_w: Vec<u16> = dst_long.as_os_str().encode_wide().chain(Some(0)).collect();

    // SAFETY: NUL-terminated UTF-16 buffers outlive synchronous MoveFileExW call; dwFlags = 0
    // forbids overwriting existing files atomically on NTFS, FAT32, exFAT, and SMB.
    let ok = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), 0) };
    if ok != 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(windows))]
fn move_file_non_replacing_sync(src: &Path, dst: &Path) -> std::io::Result<()> {
    match std::fs::hard_link(src, dst) {
        Ok(()) => {
            let _ = std::fs::remove_file(src);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {
            if dst.try_exists()? {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "destination already exists",
                ));
            }
            std::fs::rename(src, dst)
        }
        Err(e) => Err(e),
    }
}

pub(super) async fn finalize_file_non_overwrite_with_retry(
    part_path: &Path,
    final_path: &Path,
) -> Result<PathBuf, String> {
    let parent = final_path.parent().unwrap_or_else(|| Path::new(""));
    if !parent.as_os_str().is_empty() {
        tokio::fs::create_dir_all(to_long_path(parent))
            .await
            .map_err(|e| format!("Failed to create destination folder '{}': {e}", parent.display()))?;
    }

    let stem = final_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let ext = final_path
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();

    let src = part_path.to_path_buf();
    let base_dst = final_path.to_path_buf();
    let mut counter: u32 = 0;

    for delay_ms in [0u64, 50, 100, 150, 250, 400, 600, 800] {
        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }

        for _ in 0..10_000 {
            let candidate = if counter == 0 {
                base_dst.clone()
            } else if counter <= 10_000 {
                parent.join(format!("{stem} ({counter}){ext}"))
            } else {
                parent.join(format!("{stem} ({}){ext}", Uuid::new_v4()))
            };

            let s = src.clone();
            let d = candidate.clone();
            let res = tokio::task::spawn_blocking(move || move_file_non_replacing_sync(&s, &d))
                .await
                .map_err(|e| format!("Finalize worker panicked: {e}"))?;

            match res {
                Ok(()) => return Ok(candidate),
                Err(e)
                    if e.kind() == std::io::ErrorKind::AlreadyExists
                        || matches!(e.raw_os_error(), Some(80) | Some(183)) =>
                {
                    counter = counter.saturating_add(1);
                    if counter > 10_005 {
                        return Err("Exhausted non-colliding filename attempts".to_string());
                    }
                    continue;
                }
                Err(e) if matches!(e.raw_os_error(), Some(5) | Some(32)) => {
                    break;
                }
                Err(e) => {
                    return Err(format!(
                        "Failed to finalize '{}' -> '{}': {e}",
                        part_path.display(),
                        candidate.display()
                    ));
                }
            }
        }
    }

    Err(format!(
        "Timed out waiting for file lock release while finalizing '{}'",
        final_path.display()
    ))
}

fn deduplicate_relative_path(candidate: String, seen_lower: &mut HashSet<String>) -> String {
    if seen_lower.insert(candidate.to_ascii_lowercase()) {
        return candidate;
    }
    let p = Path::new(&candidate);
    let parent = p
        .parent()
        .map(|d| d.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();
    let stem = p
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let ext = p
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();

    for n in 1u32..=10_000 {
        let numbered = if parent.is_empty() {
            format!("{stem} ({n}){ext}")
        } else {
            format!("{parent}/{stem} ({n}){ext}")
        };
        if seen_lower.insert(numbered.to_ascii_lowercase()) {
            return numbered;
        }
    }
    candidate
}

pub(super) struct CollectedSendPayload {
    pub files: Vec<(PathBuf, FileManifestEntry)>,
    pub empty_dirs: Vec<String>,
    pub total_bytes: u64,
    pub skipped_count: usize,
}

pub(super) fn collect_files_to_send(paths: &[String]) -> Result<CollectedSendPayload, String> {
    if paths.is_empty() {
        return Err("No files or folders selected".to_string());
    }

    let mut collected: Vec<(PathBuf, FileManifestEntry)> = Vec::new();
    let mut empty_dirs: Vec<String> = Vec::new();
    let mut seen_rel_lower: HashSet<String> = HashSet::new();
    let mut seen_dirs_lower: HashSet<String> = HashSet::new();
    let mut total_bytes: u64 = 0;
    let mut skipped_count: usize = 0;
    let mut estimated_json_bytes: usize = 512;

    for raw in paths {
        let path = to_long_path(&PathBuf::from(raw));
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("Failed to access '{}': {e}", path.display()))?;
        if is_windows_reparse_or_symlink(&meta) {
            return Err(format!("Refusing to send symlink or junction '{}'", raw));
        }

        if meta.is_file() {
            std::fs::File::open(&path)
                .map_err(|e| format!("File '{}' is locked or unreadable: {e}", raw))?;
            let raw_name = Path::new(raw)
                .file_name()
                .ok_or_else(|| format!("Invalid file name for '{}'", raw))?
                .to_string_lossy()
                .to_string();
            let file_name = deduplicate_relative_path(raw_name, &mut seen_rel_lower);
            sanitize_relative_path(&file_name)
                .map_err(|e| format!("Invalid relative path '{}': {e}", file_name))?;

            let size = meta.len();
            let modified_unix = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);

            if collected.len() >= MAX_OFFER_FILES {
                return Err(format!("Too many files selected (limit {MAX_OFFER_FILES})"));
            }
            estimated_json_bytes = estimated_json_bytes.saturating_add(72 + file_name.len());
            if estimated_json_bytes > MAX_OFFER_ESTIMATED_JSON_BYTES {
                return Err("Selected manifest exceeds 4 MB protocol offer limit".to_string());
            }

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
            total_bytes = total_bytes
                .checked_add(size)
                .ok_or_else(|| "Total transfer size overflows u64".to_string())?;
        } else if meta.is_dir() {
            let raw_root = Path::new(raw)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "folder".to_string());
            let root_name = deduplicate_relative_path(raw_root, &mut seen_rel_lower);
            let mut dir_candidates: Vec<String> = Vec::new();
            let mut non_empty_prefixes: HashSet<String> = HashSet::new();

            for entry_res in WalkDir::new(&path).follow_links(false) {
                let entry = match entry_res {
                    Ok(e) => e,
                    Err(e) => {
                        if e.io_error()
                            .is_some_and(|ioe| ioe.kind() == std::io::ErrorKind::PermissionDenied)
                        {
                            skipped_count += 1;
                            continue;
                        }
                        return Err(format!("Failed while scanning folder '{}': {e}", raw));
                    }
                };
                if entry.path_is_symlink() {
                    continue;
                }

                let rel_inside = entry
                    .path()
                    .strip_prefix(&path)
                    .map_err(|e| format!("Failed to compute relative path: {e}"))?;

                let mut parts = vec![root_name.clone()];
                for comp in rel_inside.components() {
                    if let Component::Normal(seg) = comp {
                        parts.push(seg.to_string_lossy().to_string());
                    }
                }
                let raw_rel = parts.join("/");

                if entry.file_type().is_dir() {
                    if sanitize_relative_path(&raw_rel).is_ok()
                        && seen_dirs_lower.insert(raw_rel.to_ascii_lowercase())
                    {
                        dir_candidates.push(raw_rel);
                    }
                    continue;
                }

                if !entry.file_type().is_file() {
                    continue;
                }

                let relative_path = deduplicate_relative_path(raw_rel, &mut seen_rel_lower);
                sanitize_relative_path(&relative_path)
                    .map_err(|e| format!("Invalid relative path '{}': {e}", relative_path))?;

                let fmeta = match std::fs::symlink_metadata(entry.path()) {
                    Ok(m) => m,
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                        skipped_count += 1;
                        continue;
                    }
                    Err(e) => {
                        return Err(format!(
                            "Failed to read metadata for '{}': {e}",
                            entry.path().display()
                        ));
                    }
                };
                if is_windows_reparse_or_symlink(&fmeta) {
                    continue;
                }
                if let Err(e) = std::fs::File::open(entry.path()) {
                    if e.kind() == std::io::ErrorKind::PermissionDenied {
                        skipped_count += 1;
                        continue;
                    }
                    return Err(format!(
                        "File '{}' is locked or unreadable: {e}",
                        entry.path().display()
                    ));
                }

                if parts.len() > 1 {
                    let mut pfx = String::new();
                    for seg in &parts[..parts.len() - 1] {
                        if !pfx.is_empty() {
                            pfx.push('/');
                        }
                        pfx.push_str(seg);
                        non_empty_prefixes.insert(pfx.to_ascii_lowercase());
                    }
                }

                let size = fmeta.len();
                let modified_unix = fmeta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);

                if collected.len() >= MAX_OFFER_FILES {
                    return Err(format!("Too many files selected (limit {MAX_OFFER_FILES})"));
                }
                estimated_json_bytes =
                    estimated_json_bytes.saturating_add(72 + relative_path.len());
                if estimated_json_bytes > MAX_OFFER_ESTIMATED_JSON_BYTES {
                    return Err("Selected manifest exceeds 4 MB protocol offer limit".to_string());
                }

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
                total_bytes = total_bytes
                    .checked_add(size)
                    .ok_or_else(|| "Total transfer size overflows u64".to_string())?;
            }

            for d in dir_candidates {
                if !non_empty_prefixes.contains(&d.to_ascii_lowercase())
                    && empty_dirs.len() < MAX_OFFER_FILES
                {
                    estimated_json_bytes = estimated_json_bytes.saturating_add(4 + d.len());
                    if estimated_json_bytes > MAX_OFFER_ESTIMATED_JSON_BYTES {
                        break;
                    }
                    empty_dirs.push(d);
                }
            }
        }
    }

    if collected.is_empty() && empty_dirs.is_empty() {
        return Err("No files or folders found in the selected paths".to_string());
    }

    Ok(CollectedSendPayload {
        files: collected,
        empty_dirs,
        total_bytes,
        skipped_count,
    })
}
