//! Binary wire protocol (`FTV2`) for streaming transfers and resume handshakes.
//!
//! FastTransfer v2 — by TcalaNU (https://github.com/TcalaNU)

use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const CHUNK_SIZE: usize = 512 * 1024; // 512 KB streaming chunk
pub const SOCKET_BUFFER_SIZE: usize = 4 * 1024 * 1024; // 4 MB OS TCP buffer
pub const PROTOCOL_MAGIC: [u8; 4] = *b"FTV2";
pub const MAX_CONTROL_FRAME_PAYLOAD: usize = 64 * 1024; // 64 KB cap for control frames
pub const MAX_OFFER_FRAME_PAYLOAD: usize = 4 * 1024 * 1024; // 4 MB cap for large manifests
pub const MAX_CHUNK_FRAME_PAYLOAD: usize = CHUNK_SIZE + 8; // 8B offset + 512 KB chunk
pub const MAX_FRAME_PAYLOAD: usize = MAX_OFFER_FRAME_PAYLOAD;
const MAX_REL_PATH_LEN: usize = 512;
const MAX_REL_PATH_DEPTH: usize = 32;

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

#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid protocol magic header")]
    InvalidMagic,
    #[error("unknown frame type: 0x{0:02x}")]
    UnknownFrameType(u8),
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
}

#[derive(Debug, Clone)]
pub enum Frame {
    Offer(OfferPayload),
    Accept {
        session_id: String,
    },
    Reject {
        session_id: String,
        reason: String,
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
    ResumeReq {
        session_id: String,
        file_index: u32,
    },
    ResumeAck {
        file_index: u32,
        offset: u64,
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
}

#[derive(Serialize, Deserialize)]
struct SessionIdJson {
    session_id: String,
}

#[derive(Serialize)]
struct SessionIdRefJson<'a> {
    session_id: &'a str,
}

#[derive(Serialize, Deserialize)]
struct SessionReasonJson {
    session_id: String,
    reason: String,
}

#[derive(Serialize)]
struct SessionReasonRefJson<'a> {
    session_id: &'a str,
    reason: &'a str,
}

#[derive(Serialize, Deserialize)]
struct FileStartJson {
    file_index: u32,
    relative_path: String,
    total_size: u64,
}

#[derive(Serialize)]
struct FileStartRefJson<'a> {
    file_index: u32,
    relative_path: &'a str,
    total_size: u64,
}

#[derive(Serialize, Deserialize)]
struct ResumeReqJson {
    session_id: String,
    file_index: u32,
}

#[derive(Serialize)]
struct ResumeReqRefJson<'a> {
    session_id: &'a str,
    file_index: u32,
}

#[derive(Serialize, Deserialize)]
struct VerifyErrJson {
    file_index: u32,
    message: String,
}

#[derive(Serialize)]
struct VerifyErrRefJson<'a> {
    file_index: u32,
    message: &'a str,
}

#[inline]
fn max_payload_for_tag(tag: u8) -> Result<usize, ProtocolError> {
    match tag {
        TAG_OFFER => Ok(MAX_OFFER_FRAME_PAYLOAD),
        TAG_CHUNK => Ok(MAX_CHUNK_FRAME_PAYLOAD),
        TAG_ACCEPT | TAG_REJECT | TAG_FILE_START | TAG_PAUSE | TAG_RESUME_REQ | TAG_CANCEL
        | TAG_VERIFY_ERR => Ok(MAX_CONTROL_FRAME_PAYLOAD),
        TAG_FILE_END => Ok(36),
        TAG_RESUME_ACK => Ok(12),
        TAG_VERIFY_OK => Ok(4),
        other => Err(ProtocolError::UnknownFrameType(other)),
    }
}

#[inline]
fn encode_header(tag: u8, payload_len: usize) -> Result<[u8; HEADER_LEN], ProtocolError> {
    let max_len = max_payload_for_tag(tag)?;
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

async fn write_json_frame<W, T>(writer: &mut W, tag: u8, value: &T) -> Result<(), ProtocolError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(value)?;
    let header = encode_header(tag, payload.len())?;
    writer.write_all(&header).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Writes a `Frame::Chunk` directly from a borrowed byte slice without cloning or extra heap allocation.
pub async fn write_chunk_slice<W: AsyncWrite + Unpin>(
    writer: &mut W,
    offset: u64,
    payload: &[u8],
) -> Result<(), ProtocolError> {
    let total_len = payload
        .len()
        .checked_add(8)
        .ok_or(ProtocolError::FrameTooLarge(usize::MAX))?;
    let header = encode_header(TAG_CHUNK, total_len)?;
    let mut prefix = [0u8; HEADER_LEN + 8];
    prefix[0..HEADER_LEN].copy_from_slice(&header);
    prefix[HEADER_LEN..HEADER_LEN + 8].copy_from_slice(&offset.to_be_bytes());
    writer.write_all(&prefix).await?;
    if !payload.is_empty() {
        writer.write_all(payload).await?;
    }
    Ok(())
}

pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &Frame,
) -> Result<(), ProtocolError> {
    match frame {
        Frame::Offer(offer) => write_json_frame(writer, TAG_OFFER, offer).await,
        Frame::Accept { session_id } => {
            write_json_frame(writer, TAG_ACCEPT, &SessionIdRefJson { session_id }).await
        }
        Frame::Reject { session_id, reason } => {
            write_json_frame(
                writer,
                TAG_REJECT,
                &SessionReasonRefJson { session_id, reason },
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
                &FileStartRefJson {
                    file_index: *file_index,
                    relative_path,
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
            let header = encode_header(TAG_FILE_END, 36)?;
            let mut buf = [0u8; HEADER_LEN + 36];
            buf[0..HEADER_LEN].copy_from_slice(&header);
            buf[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&file_index.to_be_bytes());
            buf[HEADER_LEN + 4..HEADER_LEN + 36].copy_from_slice(blake3_hash);
            writer.write_all(&buf).await?;
            writer.flush().await?;
            Ok(())
        }
        Frame::Pause { session_id } => {
            write_json_frame(writer, TAG_PAUSE, &SessionIdRefJson { session_id }).await
        }
        Frame::ResumeReq {
            session_id,
            file_index,
        } => {
            write_json_frame(
                writer,
                TAG_RESUME_REQ,
                &ResumeReqRefJson {
                    session_id,
                    file_index: *file_index,
                },
            )
            .await
        }
        Frame::ResumeAck { file_index, offset } => {
            let header = encode_header(TAG_RESUME_ACK, 12)?;
            let mut buf = [0u8; HEADER_LEN + 12];
            buf[0..HEADER_LEN].copy_from_slice(&header);
            buf[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&file_index.to_be_bytes());
            buf[HEADER_LEN + 4..HEADER_LEN + 12].copy_from_slice(&offset.to_be_bytes());
            writer.write_all(&buf).await?;
            writer.flush().await?;
            Ok(())
        }
        Frame::Cancel { session_id, reason } => {
            write_json_frame(
                writer,
                TAG_CANCEL,
                &SessionReasonRefJson { session_id, reason },
            )
            .await
        }
        Frame::VerifyOk { file_index } => {
            let header = encode_header(TAG_VERIFY_OK, 4)?;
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
                &VerifyErrRefJson {
                    file_index: *file_index,
                    message,
                },
            )
            .await
        }
    }
}

pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Frame, ProtocolError> {
    let mut header = [0u8; HEADER_LEN];
    reader.read_exact(&mut header).await?;

    if header[0..4] != PROTOCOL_MAGIC {
        return Err(ProtocolError::InvalidMagic);
    }

    let tag = header[4];
    let payload_len = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) as usize;
    let max_len = max_payload_for_tag(tag)?;
    if payload_len > max_len {
        return Err(ProtocolError::FrameTooLarge(payload_len));
    }

    match tag {
        TAG_OFFER => {
            let mut buf = vec![0u8; payload_len];
            reader.read_exact(&mut buf).await?;
            let offer: OfferPayload = serde_json::from_slice(&buf)?;
            Ok(Frame::Offer(offer))
        }
        TAG_ACCEPT => {
            let mut buf = vec![0u8; payload_len];
            reader.read_exact(&mut buf).await?;
            let parsed: SessionIdJson = serde_json::from_slice(&buf)?;
            Ok(Frame::Accept {
                session_id: parsed.session_id,
            })
        }
        TAG_REJECT => {
            let mut buf = vec![0u8; payload_len];
            reader.read_exact(&mut buf).await?;
            let parsed: SessionReasonJson = serde_json::from_slice(&buf)?;
            Ok(Frame::Reject {
                session_id: parsed.session_id,
                reason: parsed.reason,
            })
        }
        TAG_FILE_START => {
            let mut buf = vec![0u8; payload_len];
            reader.read_exact(&mut buf).await?;
            let parsed: FileStartJson = serde_json::from_slice(&buf)?;
            Ok(Frame::FileStart {
                file_index: parsed.file_index,
                relative_path: parsed.relative_path,
                total_size: parsed.total_size,
            })
        }
        TAG_CHUNK => {
            if payload_len < 8 {
                return Err(ProtocolError::InvalidPayload(format!(
                    "chunk frame payload too short: {payload_len} bytes"
                )));
            }
            let mut offset_bytes = [0u8; 8];
            reader.read_exact(&mut offset_bytes).await?;
            let offset = u64::from_be_bytes(offset_bytes);
            let data_len = payload_len - 8;
            let mut payload = vec![0u8; data_len];
            if data_len > 0 {
                reader.read_exact(&mut payload).await?;
            }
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
            let mut buf = vec![0u8; payload_len];
            reader.read_exact(&mut buf).await?;
            let parsed: SessionIdJson = serde_json::from_slice(&buf)?;
            Ok(Frame::Pause {
                session_id: parsed.session_id,
            })
        }
        TAG_RESUME_REQ => {
            let mut buf = vec![0u8; payload_len];
            reader.read_exact(&mut buf).await?;
            let parsed: ResumeReqJson = serde_json::from_slice(&buf)?;
            Ok(Frame::ResumeReq {
                session_id: parsed.session_id,
                file_index: parsed.file_index,
            })
        }
        TAG_RESUME_ACK => {
            if payload_len != 12 {
                return Err(ProtocolError::InvalidPayload(format!(
                    "ResumeAck payload must be 12 bytes, got {payload_len}"
                )));
            }
            let mut buf = [0u8; 12];
            reader.read_exact(&mut buf).await?;
            let file_index = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
            let offset = u64::from_be_bytes([
                buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10], buf[11],
            ]);
            Ok(Frame::ResumeAck { file_index, offset })
        }
        TAG_CANCEL => {
            let mut buf = vec![0u8; payload_len];
            reader.read_exact(&mut buf).await?;
            let parsed: SessionReasonJson = serde_json::from_slice(&buf)?;
            Ok(Frame::Cancel {
                session_id: parsed.session_id,
                reason: parsed.reason,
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
            let mut buf = vec![0u8; payload_len];
            reader.read_exact(&mut buf).await?;
            let parsed: VerifyErrJson = serde_json::from_slice(&buf)?;
            Ok(Frame::VerifyErr {
                file_index: parsed.file_index,
                message: parsed.message,
            })
        }
        other => Err(ProtocolError::UnknownFrameType(other)),
    }
}

fn is_windows_reserved_name(segment: &str) -> bool {
    let stem = segment.split('.').next().unwrap_or(segment);
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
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
    )
}

pub fn sanitize_relative_path(rel: &str) -> Result<PathBuf, ProtocolError> {
    if rel.is_empty() || rel.len() > MAX_REL_PATH_LEN || rel.contains('\0') {
        return Err(ProtocolError::UnsafePath(rel.to_string()));
    }
    if rel.starts_with('/') || rel.starts_with('\\') {
        return Err(ProtocolError::UnsafePath(rel.to_string()));
    }
    if rel.chars().any(|c| c.is_control()) {
        return Err(ProtocolError::UnsafePath(rel.to_string()));
    }

    let mut sanitized = PathBuf::new();
    let mut depth = 0usize;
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
            || segment.contains(':')
            || segment.ends_with('.')
            || segment.ends_with(' ')
            || is_windows_reserved_name(segment)
        {
            return Err(ProtocolError::UnsafePath(rel.to_string()));
        }

        let mut comps = Path::new(segment).components();
        match (comps.next(), comps.next()) {
            (Some(Component::Normal(part)), None) => {
                sanitized.push(part);
                last_segment = segment;
            }
            _ => return Err(ProtocolError::UnsafePath(rel.to_string())),
        }
    }

    if sanitized.as_os_str().is_empty() {
        return Err(ProtocolError::UnsafePath(rel.to_string()));
    }

    // Disallow temporary transfer suffixes so a sender cannot tamper with .part / .part.meta files.
    let lower_name = last_segment.to_ascii_lowercase();
    if lower_name.ends_with(".part") || lower_name.ends_with(".part.meta") {
        return Err(ProtocolError::UnsafePath(rel.to_string()));
    }

    Ok(sanitized)
}
