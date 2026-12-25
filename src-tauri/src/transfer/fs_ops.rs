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
#[cfg(windows)]
use crate::discovery::set_windows_exclusive_addr;
use crate::protocol::{
    sanitize_relative_path, FileManifestEntry, BLOCK_SIZE, MAX_OFFER_FRAME_PAYLOAD,
    SOCKET_BUFFER_SIZE, STAGING_DIR_NAME,
};

use super::MAX_OFFER_FILES;

const MAX_OFFER_ESTIMATED_JSON_BYTES: usize = MAX_OFFER_FRAME_PAYLOAD - 200 * 1024;
const MAX_SEGMENT_UTF16_LEN: usize = 240;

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
    let _ = set_windows_exclusive_addr(&socket);
    let _ = socket.set_tcp_nodelay(true);
    let _ = socket.set_send_buffer_size(SOCKET_BUFFER_SIZE);
    let _ = socket.set_recv_buffer_size(SOCKET_BUFFER_SIZE);
    socket.set_nonblocking(true)?;
    socket.bind(&SockAddr::from(bind_addr))?;
    socket.listen(128)?;

    let std_listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(std_listener)
}

fn apply_tcp_keepalive(stream: &TcpStream) {
    let sock_ref = SockRef::from(stream);
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(10))
        .with_interval(Duration::from_secs(3));
    let _ = sock_ref.set_tcp_keepalive(&keepalive);
}

pub fn tune_tcp_stream(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock_ref = SockRef::from(stream);
    let _ = sock_ref.set_send_buffer_size(SOCKET_BUFFER_SIZE);
    let _ = sock_ref.set_recv_buffer_size(SOCKET_BUFFER_SIZE);
    apply_tcp_keepalive(stream);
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
    let _ = stream.set_nodelay(true);
    apply_tcp_keepalive(&stream);
    Ok(stream)
}

pub(super) async fn connect_tuned_tls(
    target_addr: SocketAddr,
    identity: &DeviceIdentity,
    expected_pubkey: [u8; 32],
) -> Result<TlsStream<TcpStream>, String> {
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
    if peer_pk != expected_pubkey {
        return Err("Peer certificate public key mismatch".to_string());
    }
    Ok(TlsStream::from(tls))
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

    pub(super) fn last_completed_block(&self) -> Option<[u8; 32]> {
        self.completed_blocks.last().copied()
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

pub(crate) fn to_long_path(path: &Path) -> PathBuf {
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

fn is_windows_reparse_or_symlink_meta(long_path: &Path, meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FileAttributeTagInfo, GetFileInformationByHandleEx,
            FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            OPEN_EXISTING,
        };

        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
        const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
        const IO_REPARSE_TAG_NAME_SURROGATE_BIT: u32 = 0x2000_0000;

        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            let wide: Vec<u16> = long_path
                .as_os_str()
                .encode_wide()
                .chain(Some(0))
                .collect();
            // SAFETY: `wide` is NUL-terminated UTF-16 for the duration of `CreateFileW`, and
            // `tag_info` is stack-allocated with exact `FILE_ATTRIBUTE_TAG_INFO` byte size.
            unsafe {
                let handle = CreateFileW(
                    wide.as_ptr(),
                    FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    std::ptr::null_mut(),
                );
                if handle == INVALID_HANDLE_VALUE || handle.is_null() {
                    return true;
                }
                let mut tag_info = FILE_ATTRIBUTE_TAG_INFO::default();
                let ok = GetFileInformationByHandleEx(
                    handle,
                    FileAttributeTagInfo,
                    (&mut tag_info as *mut FILE_ATTRIBUTE_TAG_INFO).cast::<core::ffi::c_void>(),
                    std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
                );
                CloseHandle(handle);
                if ok == 0 {
                    return true;
                }
                let tag = tag_info.ReparseTag;
                return tag == IO_REPARSE_TAG_SYMLINK
                    || tag == IO_REPARSE_TAG_MOUNT_POINT
                    || (tag & IO_REPARSE_TAG_NAME_SURROGATE_BIT) != 0;
            }
        }
    }
    #[cfg(not(windows))]
    let _ = long_path;
    false
}

pub(crate) fn is_windows_reparse_or_symlink_path(path: &Path) -> bool {
    let long = to_long_path(path);
    match std::fs::symlink_metadata(&long) {
        Ok(meta) => is_windows_reparse_or_symlink_meta(&long, &meta),
        Err(_) => true,
    }
}

pub(crate) fn verify_no_symlink_under(base: &Path, target: &Path) -> Result<(), String> {
    let base_long = to_long_path(base);
    let base_meta = std::fs::symlink_metadata(&base_long)
        .map_err(|e| format!("Failed to inspect receive dir '{}': {e}", base.display()))?;
    if !base_meta.is_dir() || is_windows_reparse_or_symlink_meta(&base_long, &base_meta) {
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
                if is_windows_reparse_or_symlink_meta(&cur_long, &meta) {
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

pub(crate) fn staging_part_path(save_dir: &Path, session_id: &str, file_index: u32) -> PathBuf {
    let clean_sid: String = session_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(32)
        .collect();
    to_long_path(
        &save_dir
            .join(STAGING_DIR_NAME)
            .join(format!("{clean_sid}_{file_index}.part")),
    )
}

pub(crate) async fn ensure_staging_dir(save_dir: &Path) -> Result<PathBuf, String> {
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

pub(crate) async fn open_part_file_new(part_path: &Path) -> std::io::Result<File> {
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

pub(crate) async fn remove_file_with_retry(path: &Path) {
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

fn format_numbered_filename(stem: &str, suffix: &str, ext: &str) -> String {
    let fixed_u16 = suffix.encode_utf16().count() + ext.encode_utf16().count();
    let max_stem_u16 = MAX_SEGMENT_UTF16_LEN.saturating_sub(fixed_u16);

    if stem.encode_utf16().count() <= max_stem_u16 {
        return format!("{stem}{suffix}{ext}");
    }

    let mut truncated = String::new();
    let mut used_u16 = 0usize;
    for ch in stem.chars() {
        let ch_u16 = ch.len_utf16();
        if used_u16 + ch_u16 > max_stem_u16 {
            break;
        }
        truncated.push(ch);
        used_u16 += ch_u16;
    }
    let trimmed = truncated.trim_end_matches(['.', ' ']);
    format!("{trimmed}{suffix}{ext}")
}

pub(crate) async fn finalize_file_non_overwrite_with_retry(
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

    for delay_ms in [0u64, 50, 100, 200, 400, 800, 1200, 1600, 2000, 2500] {
        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }

        for _ in 0..=10_005 {
            let candidate = if counter == 0 {
                base_dst.clone()
            } else if counter <= 10_000 {
                parent.join(format_numbered_filename(&stem, &format!(" ({counter})"), &ext))
            } else {
                let uuid = Uuid::new_v4();
                parent.join(format_numbered_filename(&stem, &format!(" ({uuid})"), &ext))
            };

            let s = src.clone();
            let d = candidate.clone();
            let (res, dst_exists) = tokio::task::spawn_blocking(move || {
                let r = move_file_non_replacing_sync(&s, &d);
                let exists = matches!(&r, Err(e) if e.raw_os_error() == Some(5))
                    && std::fs::symlink_metadata(to_long_path(&d)).is_ok();
                (r, exists)
            })
            .await
            .map_err(|e| format!("Finalize worker panicked: {e}"))?;

            match res {
                Ok(()) => return Ok(candidate),
                Err(e)
                    if e.kind() == std::io::ErrorKind::AlreadyExists
                        || matches!(e.raw_os_error(), Some(80) | Some(183))
                        || (e.raw_os_error() == Some(5) && dst_exists) =>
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
    if seen_lower.insert(candidate.to_lowercase()) {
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
        let file_part = format_numbered_filename(&stem, &format!(" ({n})"), &ext);
        let numbered = if parent.is_empty() {
            file_part
        } else {
            format!("{parent}/{file_part}")
        };
        if seen_lower.insert(numbered.to_lowercase()) {
            return numbered;
        }
    }
    candidate
}

fn deduplicate_dir_name(candidate: String, seen_lower: &mut HashSet<String>) -> String {
    if seen_lower.insert(candidate.to_lowercase()) {
        return candidate;
    }
    for n in 1u32..=10_000 {
        let numbered = format_numbered_filename(&candidate, &format!(" ({n})"), "");
        if seen_lower.insert(numbered.to_lowercase()) {
            return numbered;
        }
    }
    candidate
}

fn is_skippable_walk_io_error(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::PermissionDenied
        || matches!(err.raw_os_error(), Some(5) | Some(32) | Some(33))
}

fn push_manifest_file(
    collected: &mut Vec<(PathBuf, FileManifestEntry)>,
    total_bytes: &mut u64,
    estimated_json_bytes: &mut usize,
    disk_path: PathBuf,
    relative_path: String,
    meta: &std::fs::Metadata,
) -> Result<(), String> {
    if collected.len() >= MAX_OFFER_FILES {
        return Err(format!("Too many files selected (limit {MAX_OFFER_FILES})"));
    }
    let next_json_bytes = estimated_json_bytes.saturating_add(72 + relative_path.len());
    if next_json_bytes > MAX_OFFER_ESTIMATED_JSON_BYTES {
        return Err("Selected manifest exceeds 4 MB protocol offer limit".to_string());
    }

    let size = meta.len();
    let modified_unix = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let index =
        u32::try_from(collected.len()).map_err(|_| "Too many files selected".to_string())?;
    let next_total_bytes = total_bytes
        .checked_add(size)
        .ok_or_else(|| "Total transfer size overflows u64".to_string())?;

    *estimated_json_bytes = next_json_bytes;
    *total_bytes = next_total_bytes;
    collected.push((
        disk_path,
        FileManifestEntry {
            index,
            relative_path,
            size,
            modified_unix,
        },
    ));
    Ok(())
}

pub(crate) struct CollectedSendPayload {
    pub files: Vec<(PathBuf, FileManifestEntry)>,
    pub empty_dirs: Vec<String>,
    pub total_bytes: u64,
    pub skipped_count: usize,
}

pub(crate) fn collect_files_to_send(paths: &[String]) -> Result<CollectedSendPayload, String> {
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
        if is_windows_reparse_or_symlink_meta(&path, &meta) {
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

            push_manifest_file(
                &mut collected,
                &mut total_bytes,
                &mut estimated_json_bytes,
                path,
                file_name,
                &meta,
            )?;
        } else if meta.is_dir() {
            let raw_root = Path::new(raw)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "folder".to_string());
            let root_name = deduplicate_dir_name(raw_root, &mut seen_rel_lower);
            let mut dir_candidates: Vec<String> = Vec::new();
            let mut non_empty_prefixes: HashSet<String> = HashSet::new();

            let walker = WalkDir::new(&path)
                .follow_links(false)
                .into_iter()
                .filter_entry(|e| {
                    if e.depth() == 0 || !e.file_type().is_dir() {
                        return true;
                    }
                    if e.path_is_symlink() {
                        return false;
                    }
                    match e.metadata() {
                        Ok(m) => !is_windows_reparse_or_symlink_meta(e.path(), &m),
                        Err(_) => true,
                    }
                });

            for entry_res in walker {
                let entry = match entry_res {
                    Ok(e) => e,
                    Err(e) => {
                        if e.io_error().is_some_and(is_skippable_walk_io_error) {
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
                        && seen_dirs_lower.insert(raw_rel.to_lowercase())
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
                    Err(e) if is_skippable_walk_io_error(&e) => {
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
                if is_windows_reparse_or_symlink_meta(entry.path(), &fmeta) {
                    continue;
                }
                if let Err(e) = std::fs::File::open(entry.path()) {
                    if is_skippable_walk_io_error(&e) {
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
                        non_empty_prefixes.insert(pfx.to_lowercase());
                    }
                }

                push_manifest_file(
                    &mut collected,
                    &mut total_bytes,
                    &mut estimated_json_bytes,
                    entry.into_path(),
                    relative_path,
                    &fmeta,
                )?;
            }

            for d in dir_candidates {
                if !non_empty_prefixes.contains(&d.to_lowercase())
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

    if collected.is_empty() {
        return Err(
            "Pilih minimal 1 file untuk dikirim (folder kosong tanpa file tidak didukung)"
                .to_string(),
        );
    }

    Ok(CollectedSendPayload {
        files: collected,
        empty_dirs,
        total_bytes,
        skipped_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn deduplicate_dir_name_preserves_dots() {
        let mut seen = HashSet::new();
        assert_eq!(deduplicate_dir_name("v1.2".to_string(), &mut seen), "v1.2");
        assert_eq!(
            deduplicate_dir_name("v1.2".to_string(), &mut seen),
            "v1.2 (1)"
        );
        assert_eq!(
            deduplicate_dir_name("V1.2".to_string(), &mut seen),
            "V1.2 (2)"
        );
    }

    #[test]
    fn format_numbered_filename_truncates_utf16_safely() {
        let long_stem = "a".repeat(245);
        let out = format_numbered_filename(&long_stem, " (1)", ".txt");
        assert!(out.ends_with(" (1).txt"));
        assert_eq!(out.encode_utf16().count(), 240);

        let emoji_stem = "😀".repeat(130);
        let emoji_out = format_numbered_filename(&emoji_stem, " (12)", ".bin");
        assert!(emoji_out.ends_with(" (12).bin"));
        assert!(emoji_out.encode_utf16().count() <= 240);

        let dot_stem = format!("{}. {}", "x".repeat(231), "y".repeat(5));
        let dot_out = format_numbered_filename(&dot_stem, " (1)", ".txt");
        assert_eq!(dot_out, format!("{} (1).txt", "x".repeat(231)));
        assert!(dot_out.encode_utf16().count() <= 240);
    }

    #[tokio::test]
    async fn finalize_file_colliding_with_existing_dir_renames_instead_of_hanging() {
        let tmp = TempDirGuard::new("ft_fs_ops_dir_collide");
        let part_path = tmp.0.join("sample.part");
        std::fs::write(&part_path, b"hello world").unwrap();

        let existing_dir = tmp.0.join("report.txt");
        std::fs::create_dir(&existing_dir).unwrap();

        let finalized = finalize_file_non_overwrite_with_retry(&part_path, &existing_dir)
            .await
            .expect("should rename to report (1).txt when report.txt is a directory");

        assert_eq!(
            finalized.file_name().and_then(|n| n.to_str()),
            Some("report (1).txt")
        );
        assert_eq!(std::fs::read(&finalized).unwrap(), b"hello world");
        assert!(!part_path.exists());
        assert!(existing_dir.is_dir());
    }

    #[test]
    fn collect_files_to_send_rejects_empty_folder_only() {
        let tmp = TempDirGuard::new("ft_fs_ops_empty_only");
        let empty_sub = tmp.0.join("empty_sub");
        std::fs::create_dir(&empty_sub).unwrap();

        let err = match collect_files_to_send(&[tmp.0.to_string_lossy().into_owned()]) {
            Ok(_) => panic!("empty folder only should be rejected"),
            Err(e) => e,
        };
        assert!(err.contains("Pilih minimal 1 file"));
    }

    #[test]
    fn collect_files_to_send_keeps_empty_subdirs_when_non_empty() {
        let tmp = TempDirGuard::new("ft_fs_ops_non_empty");
        let empty_sub = tmp.0.join("empty_sub");
        std::fs::create_dir(&empty_sub).unwrap();
        std::fs::write(tmp.0.join("data.txt"), b"ok").unwrap();

        let payload = collect_files_to_send(&[tmp.0.to_string_lossy().into_owned()]).unwrap();
        assert_eq!(payload.files.len(), 1);
        assert_eq!(payload.empty_dirs.len(), 1);
        assert!(payload.empty_dirs[0].ends_with("/empty_sub"));
    }
}
