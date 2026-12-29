//! Binary wire protocol (`FTV3`) for encrypted streaming transfers and O(1) resume handshakes.
//!
//! FastTransfer v3 — by TcalaNU (https://github.com/TcalaNU)

use std::borrow::Cow;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const CHUNK_SIZE: usize = 512 * 1024; // Default 512 KB streaming chunk
pub const MIN_CHUNK_SIZE: usize = 64 * 1024;
pub const MAX_CHUNK_SIZE: usize = 4 * 1024 * 1024;
pub const BLOCK_SIZE: usize = 16 * 1024 * 1024; // 16 MiB checkpoint block for O(1) resume
pub const SOCKET_BUFFER_SIZE: usize = 4 * 1024 * 1024; // 4 MB OS TCP buffer

pub const PROTOCOL_VERSION: u16 = 3;
pub const PROTOCOL_MAGIC: [u8; 4] = *b"FTV3";
pub const STAGING_DIR_NAME: &str = ".ft-tmp";

pub const MAX_CONTROL_FRAME_PAYLOAD: usize = 64 * 1024; // 64 KB cap for control frames
pub const MAX_OFFER_FRAME_PAYLOAD: usize = 4 * 1024 * 1024; // 4 MB cap for large manifests
pub const MAX_TEXT_CHARS: usize = 10_000;
pub const MAX_TEXT_FRAME_PAYLOAD: usize = 96 * 1024; // Handles 10,000 multi-byte UTF-8 chars + JSON escaping
const MAX_CHUNK_POOL_BUFFERS: usize = 32;
const MAX_REL_PATH_LEN: usize = 4096;
const MAX_REL_PATH_DEPTH: usize = 32;
const MAX_SEGMENT_UTF16_LEN: usize = 240;

const HEADER_LEN: usize = 9; // 4B magic + 1B tag + 4B payload_len (BE u32)

const TAG_OFFER: u8 = 0x01;
const TAG_ACCEPT: u8 = 0x02;
const TAG_REJECT: u8 = 0x03;
const TAG_FILE_START: u8 = 0x04;
const TAG_CHUNK: u8 = 0x05;
const TAG_FILE_END: u8 = 0x06;
const TAG_PAUSE: u8 = 0x07;
const TAG_RESUME_REQ: u8 = 0x08;
const TAG_RESUME_ACK: u8 = 0x09;
const TAG_CANCEL: u8 = 0x0A;
const TAG_VERIFY_OK: u8 = 0x0B;
const TAG_VERIFY_ERR: u8 = 0x0C;
const TAG_UNPAUSE: u8 = 0x0D;
const TAG_HEARTBEAT: u8 = 0x0E;
pub const TAG_TEXT_MSG: u8 = 0x0F;
pub const TAG_TEXT_ACK: u8 = 0x10;

#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid protocol magic header")]
    InvalidMagic,
    #[error("unknown frame type: 0x{0:02x}")]
    UnknownFrameType(u8),
    #[error("unexpected frame in current state: {0}")]
    UnexpectedFrame(&'static str),
    #[error("frame payload too large: {0} bytes")]
    FrameTooLarge(usize),
    #[error("invalid frame payload: {0}")]
    InvalidPayload(String),
    #[error("unsafe relative path: {0}")]
    UnsafePath(String),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileManifestEntry {
    pub index: u32,
    pub relative_path: String,
    pub size: u64,
    pub modified_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfferPayload {
    pub session_id: String,
    pub sender_id: String,
    pub sender_name: String,
    pub sender_ip: String,
    pub files: Vec<FileManifestEntry>,
    pub total_bytes: u64,
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u16,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default = "default_chunk_size_u32")]
    pub preferred_chunk_size: u32,
    #[serde(default)]
    pub empty_dirs: Vec<String>,
}

fn default_protocol_version() -> u16 {
    PROTOCOL_VERSION
}

fn default_chunk_size_u32() -> u32 {
    CHUNK_SIZE as u32
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TextMessagePayload {
    pub message_id: String,
    pub sender_name: String,
    pub text: String,
    pub sent_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TextAckPayload {
    pub message_id: String,
    pub accepted: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone)]
pub enum Frame {
    Offer(OfferPayload),
    Accept {
        session_id: String,
        negotiated_chunk_size: u32,
        capabilities: Vec<String>,
        resume_token: String,
    },
    Reject {
        session_id: String,
        reason: String,
        retryable: bool,
    },
    FileStart {
        file_index: u32,
        relative_path: String,
        total_size: u64,
    },
    Chunk {
        offset: u64,
        payload: Vec<u8>,
    },
    FileEnd {
        file_index: u32,
        blake3_hash: [u8; 32],
    },
    Pause {
        session_id: String,
    },
    Unpause {
        session_id: String,
    },
    Heartbeat {
        session_id: String,
    },
    ResumeReq {
        session_id: String,
        file_index: u32,
        resume_token: String,
    },
    ResumeAck {
        file_index: u32,
        offset: u64,
        tail_block_hash: Option<[u8; 32]>,
    },
    Cancel {
        session_id: String,
        reason: String,
    },
    VerifyOk {
        file_index: u32,
    },
    VerifyErr {
        file_index: u32,
        message: String,
    },
    TextMessage(TextMessagePayload),
    TextAck(TextAckPayload),
}

impl Frame {
    pub fn tag(&self) -> u8 {
        match self {
            Frame::Offer(_) => TAG_OFFER,
            Frame::Accept { .. } => TAG_ACCEPT,
            Frame::Reject { .. } => TAG_REJECT,
            Frame::FileStart { .. } => TAG_FILE_START,
            Frame::Chunk { .. } => TAG_CHUNK,
            Frame::FileEnd { .. } => TAG_FILE_END,
            Frame::Pause { .. } => TAG_PAUSE,
            Frame::Unpause { .. } => TAG_UNPAUSE,
            Frame::Heartbeat { .. } => TAG_HEARTBEAT,
            Frame::ResumeReq { .. } => TAG_RESUME_REQ,
            Frame::ResumeAck { .. } => TAG_RESUME_ACK,
            Frame::Cancel { .. } => TAG_CANCEL,
            Frame::VerifyOk { .. } => TAG_VERIFY_OK,
            Frame::VerifyErr { .. } => TAG_VERIFY_ERR,
            Frame::TextMessage(_) => TAG_TEXT_MSG,
            Frame::TextAck(_) => TAG_TEXT_ACK,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct SessionIdJson<'a> {
    session_id: Cow<'a, str>,
}

#[derive(Serialize, Deserialize)]
struct AcceptJson<'a> {
    session_id: Cow<'a, str>,
    #[serde(default = "default_chunk_size_u32")]
    negotiated_chunk_size: u32,
    #[serde(default)]
    capabilities: Vec<String>,
    #[serde(default)]
    resume_token: Cow<'a, str>,
}

#[derive(Serialize, Deserialize)]
struct RejectJson<'a> {
    session_id: Cow<'a, str>,
    reason: Cow<'a, str>,
    #[serde(default)]
    retryable: bool,
}

#[derive(Serialize, Deserialize)]
struct FileStartJson<'a> {
    file_index: u32,
    relative_path: Cow<'a, str>,
    total_size: u64,
}

#[derive(Serialize, Deserialize)]
struct ResumeReqJson<'a> {
    session_id: Cow<'a, str>,
    file_index: u32,
    #[serde(default)]
    resume_token: Cow<'a, str>,
}

#[derive(Serialize, Deserialize)]
struct CancelJson<'a> {
    session_id: Cow<'a, str>,
    reason: Cow<'a, str>,
}

#[derive(Serialize, Deserialize)]
struct VerifyErrJson<'a> {
    file_index: u32,
    message: Cow<'a, str>,
}

#[inline]
pub fn clamp_chunk_size(requested: u32) -> usize {
    (requested as usize).clamp(MIN_CHUNK_SIZE, MAX_CHUNK_SIZE)
}

#[inline]
fn max_payload_for_tag(tag: u8, max_chunk_size: usize) -> Result<usize, ProtocolError> {
    let chunk_cap = max_chunk_size
        .clamp(MIN_CHUNK_SIZE, MAX_CHUNK_SIZE)
        .saturating_add(8);
    match tag {
        TAG_OFFER => Ok(MAX_OFFER_FRAME_PAYLOAD),
        TAG_CHUNK => Ok(chunk_cap),
        TAG_TEXT_MSG => Ok(MAX_TEXT_FRAME_PAYLOAD),
        TAG_ACCEPT | TAG_REJECT | TAG_FILE_START | TAG_PAUSE | TAG_UNPAUSE | TAG_HEARTBEAT
        | TAG_RESUME_REQ | TAG_CANCEL | TAG_VERIFY_ERR | TAG_TEXT_ACK => {
            Ok(MAX_CONTROL_FRAME_PAYLOAD)
        }
        TAG_FILE_END => Ok(36),
        TAG_RESUME_ACK => Ok(45),
        TAG_VERIFY_OK => Ok(4),
        other => Err(ProtocolError::UnknownFrameType(other)),
    }
}

#[inline]
fn encode_header(
    tag: u8,
    payload_len: usize,
    max_chunk_size: usize,
) -> Result<[u8; HEADER_LEN], ProtocolError> {
    let max_len = max_payload_for_tag(tag, max_chunk_size)?;
    if payload_len > max_len {
        return Err(ProtocolError::FrameTooLarge(payload_len));
    }
    let len_u32 = u32::try_from(payload_len).map_err(|_| ProtocolError::FrameTooLarge(payload_len))?;
    let mut header = [0u8; HEADER_LEN];
    header[0..4].copy_from_slice(&PROTOCOL_MAGIC);
    header[4] = tag;
    header[5..9].copy_from_slice(&len_u32.to_be_bytes());
    Ok(header)
}

async fn write_all_two_slices<W: AsyncWrite + Unpin>(
    writer: &mut W,
    mut a: &[u8],
    mut b: &[u8],
) -> std::io::Result<()> {
    use std::io::IoSlice;
    while !a.is_empty() || !b.is_empty() {
        let n = if a.is_empty() {
            writer.write(b).await?
        } else if b.is_empty() {
            writer.write(a).await?
        } else {
            writer
                .write_vectored(&[IoSlice::new(a), IoSlice::new(b)])
                .await?
        };
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "failed to write whole buffer",
            ));
        }
        if n < a.len() {
            a = &a[n..];
        } else {
            let rem = n - a.len();
            a = &[];
            b = &b[rem..];
        }
    }
    Ok(())
}

async fn write_json_frame<W, T>(writer: &mut W, tag: u8, value: &T) -> Result<(), ProtocolError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(value)?;
    let header = encode_header(tag, payload.len(), MAX_CHUNK_SIZE)?;
    write_all_two_slices(writer, &header, &payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Writes a `Frame::Chunk` using vectored I/O (single TLS record / TCP write, no per-chunk flush).
pub async fn write_chunk_slice<W: AsyncWrite + Unpin>(
    writer: &mut W,
    offset: u64,
    payload: &[u8],
) -> Result<(), ProtocolError> {
    if payload.is_empty() {
        return Err(ProtocolError::InvalidPayload(
            "cannot transmit 0-byte chunk".to_string(),
        ));
    }
    let total_len = payload
        .len()
        .checked_add(8)
        .ok_or(ProtocolError::FrameTooLarge(usize::MAX))?;
    let header = encode_header(TAG_CHUNK, total_len, MAX_CHUNK_SIZE)?;
    let mut prefix = [0u8; HEADER_LEN + 8];
    prefix[0..HEADER_LEN].copy_from_slice(&header);
    prefix[HEADER_LEN..HEADER_LEN + 8].copy_from_slice(&offset.to_be_bytes());
    write_all_two_slices(writer, &prefix, payload).await?;
    Ok(())
}

pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &Frame,
) -> Result<(), ProtocolError> {
    match frame {
        Frame::Offer(offer) => write_json_frame(writer, TAG_OFFER, offer).await,
        Frame::Accept {
            session_id,
            negotiated_chunk_size,
            capabilities,
            resume_token,
        } => {
            write_json_frame(
                writer,
                TAG_ACCEPT,
                &AcceptJson {
                    session_id: Cow::Borrowed(session_id),
                    negotiated_chunk_size: *negotiated_chunk_size,
                    capabilities: capabilities.clone(),
                    resume_token: Cow::Borrowed(resume_token),
                },
            )
            .await
        }
        Frame::Reject {
            session_id,
            reason,
            retryable,
        } => {
            write_json_frame(
                writer,
                TAG_REJECT,
                &RejectJson {
                    session_id: Cow::Borrowed(session_id),
                    reason: Cow::Borrowed(reason),
                    retryable: *retryable,
                },
            )
            .await
        }
        Frame::FileStart {
            file_index,
            relative_path,
            total_size,
        } => {
            write_json_frame(
                writer,
                TAG_FILE_START,
                &FileStartJson {
                    file_index: *file_index,
                    relative_path: Cow::Borrowed(relative_path),
                    total_size: *total_size,
                },
            )
            .await
        }
        Frame::Chunk { offset, payload } => write_chunk_slice(writer, *offset, payload).await,
        Frame::FileEnd {
            file_index,
            blake3_hash,
        } => {
            let header = encode_header(TAG_FILE_END, 36, MAX_CHUNK_SIZE)?;
            let mut buf = [0u8; HEADER_LEN + 36];
            buf[0..HEADER_LEN].copy_from_slice(&header);
            buf[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&file_index.to_be_bytes());
            buf[HEADER_LEN + 4..HEADER_LEN + 36].copy_from_slice(blake3_hash);
            writer.write_all(&buf).await?;
            writer.flush().await?;
            Ok(())
        }
        Frame::Pause { session_id } => {
            write_json_frame(
                writer,
                TAG_PAUSE,
                &SessionIdJson {
                    session_id: Cow::Borrowed(session_id),
                },
            )
            .await
        }
        Frame::Unpause { session_id } => {
            write_json_frame(
                writer,
                TAG_UNPAUSE,
                &SessionIdJson {
                    session_id: Cow::Borrowed(session_id),
                },
            )
            .await
        }
        Frame::Heartbeat { session_id } => {
            write_json_frame(
                writer,
                TAG_HEARTBEAT,
                &SessionIdJson {
                    session_id: Cow::Borrowed(session_id),
                },
            )
            .await
        }
        Frame::ResumeReq {
            session_id,
            file_index,
            resume_token,
        } => {
            write_json_frame(
                writer,
                TAG_RESUME_REQ,
                &ResumeReqJson {
                    session_id: Cow::Borrowed(session_id),
                    file_index: *file_index,
                    resume_token: Cow::Borrowed(resume_token),
                },
            )
            .await
        }
        Frame::ResumeAck {
            file_index,
            offset,
            tail_block_hash,
        } => {
            let header = encode_header(TAG_RESUME_ACK, 45, MAX_CHUNK_SIZE)?;
            let mut buf = [0u8; HEADER_LEN + 45];
            buf[0..HEADER_LEN].copy_from_slice(&header);
            buf[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&file_index.to_be_bytes());
            buf[HEADER_LEN + 4..HEADER_LEN + 12].copy_from_slice(&offset.to_be_bytes());
            if let Some(hash) = tail_block_hash {
                buf[HEADER_LEN + 12] = 1;
                buf[HEADER_LEN + 13..HEADER_LEN + 45].copy_from_slice(hash);
            } else {
                buf[HEADER_LEN + 12] = 0;
            }
            writer.write_all(&buf).await?;
            writer.flush().await?;
            Ok(())
        }
        Frame::Cancel { session_id, reason } => {
            write_json_frame(
                writer,
                TAG_CANCEL,
                &CancelJson {
                    session_id: Cow::Borrowed(session_id),
                    reason: Cow::Borrowed(reason),
                },
            )
            .await
        }
        Frame::VerifyOk { file_index } => {
            let header = encode_header(TAG_VERIFY_OK, 4, MAX_CHUNK_SIZE)?;
            let mut buf = [0u8; HEADER_LEN + 4];
            buf[0..HEADER_LEN].copy_from_slice(&header);
            buf[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&file_index.to_be_bytes());
            writer.write_all(&buf).await?;
            writer.flush().await?;
            Ok(())
        }
        Frame::VerifyErr {
            file_index,
            message,
        } => {
            write_json_frame(
                writer,
                TAG_VERIFY_ERR,
                &VerifyErrJson {
                    file_index: *file_index,
                    message: Cow::Borrowed(message),
                },
            )
            .await
        }
        Frame::TextMessage(payload) => write_json_frame(writer, TAG_TEXT_MSG, payload).await,
        Frame::TextAck(payload) => write_json_frame(writer, TAG_TEXT_ACK, payload).await,
    }
}

#[derive(Debug, Clone)]
pub struct ChunkBufferPool {
    buffers: Arc<Mutex<Vec<Vec<u8>>>>,
    max_buffers: usize,
}

impl Default for ChunkBufferPool {
    fn default() -> Self {
        Self::new(MAX_CHUNK_POOL_BUFFERS)
    }
}

impl ChunkBufferPool {
    /// Creates a bounded pool holding up to `cap` reusable chunk buffers (capped at 32).
    pub fn new(cap: usize) -> Self {
        let max_buffers = cap.min(MAX_CHUNK_POOL_BUFFERS);
        Self {
            buffers: Arc::new(Mutex::new(Vec::with_capacity(max_buffers))),
            max_buffers,
        }
    }

    /// Takes a cleared buffer with at least `min_cap` capacity, or allocates a fresh one.
    pub fn take(&self, min_cap: usize) -> Vec<u8> {
        let target_cap = min_cap.min(MAX_CHUNK_SIZE);
        let mut guard = self.buffers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(idx) = guard.iter().rposition(|buf| buf.capacity() >= target_cap) {
            let mut buf = guard.swap_remove(idx);
            buf.clear();
            return buf;
        }
        if self.max_buffers > 0 && guard.len() >= self.max_buffers {
            if let Some(mut buf) = guard.pop() {
                drop(guard);
                buf.clear();
                buf.reserve(target_cap);
                return buf;
            }
        }
        drop(guard);
        Vec::with_capacity(target_cap)
    }

    /// Returns a buffer to the pool if space remains and its capacity is within bounds.
    pub fn put(&self, mut buf: Vec<u8>) {
        if self.max_buffers == 0 || buf.capacity() == 0 || buf.capacity() > MAX_CHUNK_SIZE {
            return;
        }
        buf.clear();
        let mut guard = self.buffers.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() < self.max_buffers {
            guard.push(buf);
        }
    }
}

/// Incrementally reads `len` bytes without upfront large allocation from an untrusted header.
/// When a pre-sized pooled buffer is provided (after `max_payload_for_tag` validation),
/// reads directly into its spare capacity without extra reallocations.
async fn read_exact_incremental<R: AsyncRead + Unpin>(
    reader: &mut R,
    len: usize,
    pooled_buf: Option<Vec<u8>>,
) -> Result<Vec<u8>, ProtocolError> {
    let mut out = match pooled_buf {
        Some(mut buf) => {
            buf.clear();
            buf
        }
        None => Vec::with_capacity(len.min(64 * 1024)),
    };

    if out.capacity() >= len {
        let mut limited = reader.take(len as u64);
        while out.len() < len {
            let n = limited.read_buf(&mut out).await?;
            if n == 0 {
                return Err(ProtocolError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "stream closed before full frame payload arrived",
                )));
            }
        }
        return Ok(out);
    }

    let mut limited = reader.take(len as u64);
    limited.read_to_end(&mut out).await?;
    if out.len() != len {
        return Err(ProtocolError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "stream closed before full frame payload arrived",
        )));
    }
    Ok(out)
}

pub async fn read_frame_bounded<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_chunk_size: usize,
    allow_offer: bool,
) -> Result<Frame, ProtocolError> {
    read_frame_bounded_pooled(reader, max_chunk_size, allow_offer, None).await
}

pub async fn read_frame_bounded_pooled<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_chunk_size: usize,
    allow_offer: bool,
    pool: Option<&ChunkBufferPool>,
) -> Result<Frame, ProtocolError> {
    let mut header = [0u8; HEADER_LEN];
    reader.read_exact(&mut header).await?;

    if header[0..4] != PROTOCOL_MAGIC {
        return Err(ProtocolError::InvalidMagic);
    }

    let tag = header[4];
    if tag == TAG_OFFER && !allow_offer {
        return Err(ProtocolError::UnexpectedFrame("Offer after handshake"));
    }

    let payload_len = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) as usize;
    let max_len = max_payload_for_tag(tag, max_chunk_size)?;
    if payload_len > max_len {
        return Err(ProtocolError::FrameTooLarge(payload_len));
    }

    match tag {
        TAG_OFFER => {
            let buf = read_exact_incremental(reader, payload_len, None).await?;
            let offer: OfferPayload = serde_json::from_slice(&buf)?;
            Ok(Frame::Offer(offer))
        }
        TAG_ACCEPT => {
            let buf = read_exact_incremental(reader, payload_len, None).await?;
            let parsed: AcceptJson<'_> = serde_json::from_slice(&buf)?;
            Ok(Frame::Accept {
                session_id: parsed.session_id.into_owned(),
                negotiated_chunk_size: parsed.negotiated_chunk_size,
                capabilities: parsed.capabilities,
                resume_token: parsed.resume_token.into_owned(),
            })
        }
        TAG_REJECT => {
            let buf = read_exact_incremental(reader, payload_len, None).await?;
            let parsed: RejectJson<'_> = serde_json::from_slice(&buf)?;
            Ok(Frame::Reject {
                session_id: parsed.session_id.into_owned(),
                reason: parsed.reason.into_owned(),
                retryable: parsed.retryable,
            })
        }
        TAG_FILE_START => {
            let buf = read_exact_incremental(reader, payload_len, None).await?;
            let parsed: FileStartJson<'_> = serde_json::from_slice(&buf)?;
            Ok(Frame::FileStart {
                file_index: parsed.file_index,
                relative_path: parsed.relative_path.into_owned(),
                total_size: parsed.total_size,
            })
        }
        TAG_CHUNK => {
            if payload_len <= 8 {
                return Err(ProtocolError::InvalidPayload(format!(
                    "chunk frame must carry at least 1 payload byte, got {payload_len} total"
                )));
            }
            let mut offset_bytes = [0u8; 8];
            reader.read_exact(&mut offset_bytes).await?;
            let offset = u64::from_be_bytes(offset_bytes);
            let data_len = payload_len - 8;
            let pooled_buf = pool.map(|p| p.take(data_len));
            let payload = read_exact_incremental(reader, data_len, pooled_buf).await?;
            Ok(Frame::Chunk { offset, payload })
        }
        TAG_FILE_END => {
            if payload_len != 36 {
                return Err(ProtocolError::InvalidPayload(format!(
                    "FileEnd payload must be 36 bytes, got {payload_len}"
                )));
            }
            let mut buf = [0u8; 36];
            reader.read_exact(&mut buf).await?;
            let file_index = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
            let mut blake3_hash = [0u8; 32];
            blake3_hash.copy_from_slice(&buf[4..36]);
            Ok(Frame::FileEnd {
                file_index,
                blake3_hash,
            })
        }
        TAG_PAUSE => {
            let buf = read_exact_incremental(reader, payload_len, None).await?;
            let parsed: SessionIdJson<'_> = serde_json::from_slice(&buf)?;
            Ok(Frame::Pause {
                session_id: parsed.session_id.into_owned(),
            })
        }
        TAG_UNPAUSE => {
            let buf = read_exact_incremental(reader, payload_len, None).await?;
            let parsed: SessionIdJson<'_> = serde_json::from_slice(&buf)?;
            Ok(Frame::Unpause {
                session_id: parsed.session_id.into_owned(),
            })
        }
        TAG_HEARTBEAT => {
            let buf = read_exact_incremental(reader, payload_len, None).await?;
            let parsed: SessionIdJson<'_> = serde_json::from_slice(&buf)?;
            Ok(Frame::Heartbeat {
                session_id: parsed.session_id.into_owned(),
            })
        }
        TAG_RESUME_REQ => {
            let buf = read_exact_incremental(reader, payload_len, None).await?;
            let parsed: ResumeReqJson<'_> = serde_json::from_slice(&buf)?;
            Ok(Frame::ResumeReq {
                session_id: parsed.session_id.into_owned(),
                file_index: parsed.file_index,
                resume_token: parsed.resume_token.into_owned(),
            })
        }
        TAG_RESUME_ACK => {
            if payload_len != 12 && payload_len != 45 {
                return Err(ProtocolError::InvalidPayload(format!(
                    "ResumeAck payload must be 12 or 45 bytes, got {payload_len}"
                )));
            }
            let mut head = [0u8; 12];
            reader.read_exact(&mut head).await?;
            let file_index = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
            let offset = u64::from_be_bytes([
                head[4], head[5], head[6], head[7], head[8], head[9], head[10], head[11],
            ]);
            let tail_block_hash = if payload_len == 45 {
                let mut flag = [0u8; 1];
                reader.read_exact(&mut flag).await?;
                let mut hash = [0u8; 32];
                reader.read_exact(&mut hash).await?;
                if flag[0] == 1 {
                    Some(hash)
                } else {
                    None
                }
            } else {
                None
            };
            Ok(Frame::ResumeAck {
                file_index,
                offset,
                tail_block_hash,
            })
        }
        TAG_CANCEL => {
            let buf = read_exact_incremental(reader, payload_len, None).await?;
            let parsed: CancelJson<'_> = serde_json::from_slice(&buf)?;
            Ok(Frame::Cancel {
                session_id: parsed.session_id.into_owned(),
                reason: parsed.reason.into_owned(),
            })
        }
        TAG_VERIFY_OK => {
            if payload_len != 4 {
                return Err(ProtocolError::InvalidPayload(format!(
                    "VerifyOk payload must be 4 bytes, got {payload_len}"
                )));
            }
            let mut buf = [0u8; 4];
            reader.read_exact(&mut buf).await?;
            let file_index = u32::from_be_bytes(buf);
            Ok(Frame::VerifyOk { file_index })
        }
        TAG_VERIFY_ERR => {
            let buf = read_exact_incremental(reader, payload_len, None).await?;
            let parsed: VerifyErrJson<'_> = serde_json::from_slice(&buf)?;
            Ok(Frame::VerifyErr {
                file_index: parsed.file_index,
                message: parsed.message.into_owned(),
            })
        }
        TAG_TEXT_MSG => {
            let buf = read_exact_incremental(reader, payload_len, None).await?;
            let parsed: TextMessagePayload = serde_json::from_slice(&buf)?;
            Ok(Frame::TextMessage(parsed))
        }
        TAG_TEXT_ACK => {
            let buf = read_exact_incremental(reader, payload_len, None).await?;
            let parsed: TextAckPayload = serde_json::from_slice(&buf)?;
            Ok(Frame::TextAck(parsed))
        }
        other => Err(ProtocolError::UnknownFrameType(other)),
    }
}

#[inline]
pub fn is_bidi_or_control_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{061C}'
        )
}

pub fn sanitize_display_name(raw: &str, fallback: &str, max_len: usize) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !is_bidi_or_control_char(*c))
        .take(max_len)
        .collect();
    if cleaned.trim().is_empty() {
        fallback.to_string()
    } else {
        cleaned.trim().to_string()
    }
}

pub fn sanitize_text_message(raw: &str) -> Result<String, String> {
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let cleaned: String = normalized
        .chars()
        .filter(|&c| c == '\n' || c == '\t' || !is_bidi_or_control_char(c))
        .collect();
    if cleaned.trim().is_empty() {
        return Err("Teks tidak boleh kosong".to_string());
    }
    if cleaned.chars().count() > MAX_TEXT_CHARS {
        return Err("Panjang teks melebihi batas 10.000 karakter".to_string());
    }
    Ok(cleaned)
}

fn is_windows_reserved_name(segment: &str) -> bool {
    // Trim trailing spaces on the stem before checking (`CON .txt` -> `CON`)
    let stem = segment
        .split('.')
        .next()
        .unwrap_or(segment)
        .trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        return true;
    }

    // Also block Windows superscript COM¹/²/³ and LPT¹/²/³ device aliases
    let chars: Vec<char> = stem.chars().collect();
    if chars.len() == 4 {
        let prefix: String = chars[..3].iter().collect();
        let prefix_upper = prefix.to_ascii_uppercase();
        if (prefix_upper == "COM" || prefix_upper == "LPT")
            && matches!(chars[3], '\u{00B9}' | '\u{00B2}' | '\u{00B3}')
        {
            return true;
        }
    }

    false
}

fn has_illegal_windows_chars(segment: &str) -> bool {
    segment
        .chars()
        .any(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*' | ':'))
}

pub fn sanitize_relative_path(rel: &str) -> Result<PathBuf, ProtocolError> {
    if rel.is_empty() || rel.len() > MAX_REL_PATH_LEN || rel.contains('\0') {
        return Err(ProtocolError::UnsafePath(rel.to_string()));
    }
    if rel.starts_with('/') || rel.starts_with('\\') {
        return Err(ProtocolError::UnsafePath(rel.to_string()));
    }
    if rel.chars().any(is_bidi_or_control_char) {
        return Err(ProtocolError::UnsafePath(rel.to_string()));
    }

    let mut sanitized = PathBuf::new();
    let mut depth = 0usize;
    let mut first_segment = "";
    let mut last_segment = "";
    for segment in rel.split(['/', '\\']) {
        if segment.is_empty() || segment == "." {
            continue;
        }
        depth += 1;
        if depth > MAX_REL_PATH_DEPTH {
            return Err(ProtocolError::UnsafePath(rel.to_string()));
        }
        if segment == ".."
            || has_illegal_windows_chars(segment)
            || segment.ends_with('.')
            || segment.ends_with(' ')
            || is_windows_reserved_name(segment)
            || segment.encode_utf16().count() > MAX_SEGMENT_UTF16_LEN
        {
            return Err(ProtocolError::UnsafePath(rel.to_string()));
        }

        let mut comps = Path::new(segment).components();
        match (comps.next(), comps.next()) {
            (Some(Component::Normal(part)), None) => {
                if first_segment.is_empty() {
                    first_segment = segment;
                }
                sanitized.push(part);
                last_segment = segment;
            }
            _ => return Err(ProtocolError::UnsafePath(rel.to_string())),
        }
    }

    if sanitized.as_os_str().is_empty() {
        return Err(ProtocolError::UnsafePath(rel.to_string()));
    }

    // Disallow writing into the internal staging directory or temporary suffixes.
    if first_segment.eq_ignore_ascii_case(STAGING_DIR_NAME) {
        return Err(ProtocolError::UnsafePath(rel.to_string()));
    }
    let lower_name = last_segment.to_ascii_lowercase();
    if lower_name.ends_with(".part") || lower_name.ends_with(".part.meta") {
        return Err(ProtocolError::UnsafePath(rel.to_string()));
    }

    Ok(sanitized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[test]
    fn sanitize_rejects_traversal_reserved_bidi_and_staging() {
        assert!(sanitize_relative_path("../secret.txt").is_err());
        assert!(sanitize_relative_path("a/../b.txt").is_err());
        assert!(sanitize_relative_path("/etc/passwd").is_err());
        assert!(sanitize_relative_path("C:evil.txt").is_err());
        assert!(sanitize_relative_path("foo:ads").is_err());
        assert!(sanitize_relative_path("CON").is_err());
        assert!(sanitize_relative_path("CON .txt").is_err());
        assert!(sanitize_relative_path("sub/LPT\u{00B2}.bin").is_err());
        assert!(sanitize_relative_path("CONIN$").is_err());
        assert!(sanitize_relative_path("bad<file>.txt").is_err());
        assert!(sanitize_relative_path("evil\u{202E}gpj.exe").is_err());
        assert!(sanitize_relative_path(".ft-tmp/hijack.part").is_err());
        assert!(sanitize_relative_path("foo.part").is_err());
        assert!(sanitize_relative_path("foo.part.meta").is_err());

        let ok = sanitize_relative_path("Folder/sub/file (1).txt").unwrap();
        assert_eq!(ok, Path::new("Folder").join("sub").join("file (1).txt"));

        // Long relative paths (> 512 up to 4096) are allowed when segment and depth limits hold.
        let deep_long = vec!["a".repeat(200); 10].join("/");
        assert!(deep_long.len() > 512 && deep_long.len() <= 4096);
        assert!(sanitize_relative_path(&deep_long).is_ok());

        let too_long = vec!["a".repeat(200); 21].join("/");
        assert!(too_long.len() > 4096);
        assert!(sanitize_relative_path(&too_long).is_err());
    }

    #[tokio::test]
    async fn chunk_buffer_pool_reuses_allocations_and_respects_bounds() {
        let pool = ChunkBufferPool::new(2);
        let (mut client, mut server) = duplex(2 * 1024 * 1024);

        let chunk1 = vec![0x11u8; CHUNK_SIZE];
        let chunk2 = vec![0x22u8; CHUNK_SIZE];
        let send_task = tokio::spawn(async move {
            write_chunk_slice(&mut client, 0, &chunk1).await.unwrap();
            write_chunk_slice(&mut client, CHUNK_SIZE as u64, &chunk2)
                .await
                .unwrap();
        });

        let payload1 = match read_frame_bounded_pooled(&mut server, CHUNK_SIZE, false, Some(&pool))
            .await
            .unwrap()
        {
            Frame::Chunk { offset, payload } => {
                assert_eq!(offset, 0);
                assert_eq!(payload.len(), CHUNK_SIZE);
                payload
            }
            _ => panic!("expected Chunk"),
        };
        let ptr1 = payload1.as_ptr();
        let cap1 = payload1.capacity();
        assert!(cap1 >= CHUNK_SIZE);
        pool.put(payload1);

        let payload2 = match read_frame_bounded_pooled(&mut server, CHUNK_SIZE, false, Some(&pool))
            .await
            .unwrap()
        {
            Frame::Chunk { offset, payload } => {
                assert_eq!(offset, CHUNK_SIZE as u64);
                assert_eq!(payload.len(), CHUNK_SIZE);
                assert_eq!(payload[0], 0x22);
                payload
            }
            _ => panic!("expected Chunk"),
        };
        assert_eq!(payload2.as_ptr(), ptr1);
        assert_eq!(payload2.capacity(), cap1);

        // Pool respects capacity bound of 2 buffers.
        let b1 = pool.take(1024);
        let b2 = pool.take(1024);
        let b3 = pool.take(1024);
        pool.put(payload2);
        pool.put(b1);
        pool.put(b2);
        pool.put(b3);
        assert_eq!(pool.buffers.lock().unwrap().len(), 2);

        send_task.await.unwrap();
    }

    #[tokio::test]
    async fn frame_roundtrip_and_bounds() {
        let (mut client, mut server) = duplex(1024 * 1024);

        let frames = vec![
            Frame::Accept {
                session_id: "s1".to_string(),
                negotiated_chunk_size: CHUNK_SIZE as u32,
                capabilities: vec!["tls13".to_string(), "block-root-v3".to_string()],
                resume_token: "tok123".to_string(),
            },
            Frame::Reject {
                session_id: "s1".to_string(),
                reason: "busy".to_string(),
                retryable: true,
            },
            Frame::Chunk {
                offset: 1024,
                payload: vec![7u8; 256],
            },
            Frame::Unpause {
                session_id: "s1".to_string(),
            },
            Frame::Heartbeat {
                session_id: "s1".to_string(),
            },
            Frame::ResumeAck {
                file_index: 2,
                offset: 16 * 1024 * 1024,
                tail_block_hash: Some([0xAB; 32]),
            },
            Frame::FileEnd {
                file_index: 2,
                blake3_hash: [0xCD; 32],
            },
        ];

        let send_task = tokio::spawn(async move {
            for f in &frames {
                write_frame(&mut client, f).await.unwrap();
            }
        });

        assert!(matches!(
            read_frame_bounded(&mut server, CHUNK_SIZE, false).await.unwrap(),
            Frame::Accept { .. }
        ));
        assert!(matches!(
            read_frame_bounded(&mut server, CHUNK_SIZE, false).await.unwrap(),
            Frame::Reject { retryable: true, .. }
        ));
        match read_frame_bounded(&mut server, CHUNK_SIZE, false).await.unwrap() {
            Frame::Chunk { offset, payload } => {
                assert_eq!(offset, 1024);
                assert_eq!(payload.len(), 256);
            }
            _ => panic!("expected Chunk"),
        }
        assert!(matches!(
            read_frame_bounded(&mut server, CHUNK_SIZE, false).await.unwrap(),
            Frame::Unpause { .. }
        ));
        assert!(matches!(
            read_frame_bounded(&mut server, CHUNK_SIZE, false).await.unwrap(),
            Frame::Heartbeat { .. }
        ));
        match read_frame_bounded(&mut server, CHUNK_SIZE, false).await.unwrap() {
            Frame::ResumeAck {
                file_index,
                offset,
                tail_block_hash,
            } => {
                assert_eq!(file_index, 2);
                assert_eq!(offset, 16 * 1024 * 1024);
                assert_eq!(tail_block_hash, Some([0xAB; 32]));
            }
            _ => panic!("expected ResumeAck"),
        }
        assert!(matches!(
            read_frame_bounded(&mut server, CHUNK_SIZE, false).await.unwrap(),
            Frame::FileEnd { .. }
        ));
        send_task.await.unwrap();
    }

    #[tokio::test]
    async fn text_message_and_ack_frame_roundtrip() {
        let (mut client, mut server) = duplex(256 * 1024);

        let text_msg = TextMessagePayload {
            message_id: "msg-123".to_string(),
            sender_name: "Laptop-A".to_string(),
            text: "Halo\tFastTransfer!\nBaris 2: <script>alert(\"ok\")</script> 🚀".to_string(),
            sent_at_unix: 1_700_000_000,
        };
        let text_ack_ok = TextAckPayload {
            message_id: "msg-123".to_string(),
            accepted: true,
            reason: None,
        };
        let text_ack_err = TextAckPayload {
            message_id: "msg-456".to_string(),
            accepted: false,
            reason: Some("rejected".to_string()),
        };

        let frames = vec![
            Frame::TextMessage(text_msg.clone()),
            Frame::TextAck(text_ack_ok.clone()),
            Frame::TextAck(text_ack_err.clone()),
        ];
        assert_eq!(frames[0].tag(), TAG_TEXT_MSG);
        assert_eq!(frames[1].tag(), TAG_TEXT_ACK);

        let send_task = tokio::spawn(async move {
            for f in &frames {
                write_frame(&mut client, f).await.unwrap();
            }
        });

        match read_frame_bounded(&mut server, CHUNK_SIZE, true).await.unwrap() {
            Frame::TextMessage(got) => assert_eq!(got, text_msg),
            _ => panic!("expected TextMessage"),
        }
        match read_frame_bounded(&mut server, CHUNK_SIZE, false).await.unwrap() {
            Frame::TextAck(got) => assert_eq!(got, text_ack_ok),
            _ => panic!("expected TextAck"),
        }
        match read_frame_bounded(&mut server, CHUNK_SIZE, false).await.unwrap() {
            Frame::TextAck(got) => assert_eq!(got, text_ack_err),
            _ => panic!("expected TextAck"),
        }
        send_task.await.unwrap();

        // Ensure 10,000 multi-byte UTF-8 chars fit under MAX_TEXT_FRAME_PAYLOAD.
        let big_text = "🚀".repeat(MAX_TEXT_CHARS);
        let big_payload = TextMessagePayload {
            message_id: "msg-big".to_string(),
            sender_name: "Peer".to_string(),
            text: big_text,
            sent_at_unix: 1_700_000_001,
        };
        let encoded = serde_json::to_vec(&big_payload).unwrap();
        assert!(encoded.len() <= MAX_TEXT_FRAME_PAYLOAD);
    }

    #[test]
    fn sanitize_text_message_rules() {
        // Normalizes CRLF/CR, preserves \n, \t, quotes, and HTML-like tags without escaping.
        let raw = "Satu\r\nDua\tTiga\r\"Empat\" & <script>alert('x')</script>";
        let cleaned = sanitize_text_message(raw).unwrap();
        assert_eq!(
            cleaned,
            "Satu\nDua\tTiga\n\"Empat\" & <script>alert('x')</script>"
        );

        // Strips NUL, BiDi overrides, and other control chars while keeping \n and \t.
        let dirty = "Hi\0 \u{202E}evil\u{2066}\x07\n\tWorld";
        let cleaned_dirty = sanitize_text_message(dirty).unwrap();
        assert_eq!(cleaned_dirty, "Hi evil\n\tWorld");

        // Rejects empty or whitespace/control-only input.
        assert_eq!(
            sanitize_text_message("   \r\n\t\0\u{202E}  ").unwrap_err(),
            "Teks tidak boleh kosong"
        );

        // Accepts exactly 10,000 chars and rejects 10,001 chars.
        let exact = "a".repeat(MAX_TEXT_CHARS);
        assert!(sanitize_text_message(&exact).is_ok());

        let too_many = "a".repeat(MAX_TEXT_CHARS + 1);
        assert_eq!(
            sanitize_text_message(&too_many).unwrap_err(),
            "Panjang teks melebihi batas 10.000 karakter"
        );
    }
}
