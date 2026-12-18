//! Authenticated private session store for O(1) multi-file disconnect recovery.
//!
//! Stored under `%LOCALAPPDATA%\com.fasttransfer.app\sessions\<session_id>.session.json`
//! and authenticated via `blake3::keyed_hash` using the device's local `store_key`.
//!
//! FastTransfer v3 — by TcalaNU (https://github.com/TcalaNU)

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto::{bytes_to_hex, hex_to_bytes};
use crate::protocol::FileManifestEntry;

const SESSIONS_DIR_NAME: &str = "sessions";
const ENVELOPE_VERSION: u32 = 1;
const MAX_SESSION_FILE_BYTES: u64 = 8 * 1024 * 1024;
pub const DEFAULT_SESSION_TTL_SECS: u64 = 24 * 60 * 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredSession {
    pub session_id: String,
    pub peer_pubkey_hex: String,
    pub peer_ip: String,
    pub sender_name: String,
    pub resume_token_hash_hex: String,
    pub save_dir: PathBuf,
    pub negotiated_chunk_size: u32,
    pub block_size: u32,
    pub files: Vec<FileManifestEntry>,
    pub completed_files: HashMap<u32, [u8; 32]>,
    pub completed_bytes: u64,
    /// Per-file list of verified consecutive `block_size` (16 MiB) block digests.
    pub file_block_hashes: HashMap<u32, Vec<[u8; 32]>>,
    pub created_at_unix: u64,
    pub updated_at_unix: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct SignedEnvelope {
    version: u32,
    payload_json: String,
    mac_hex: String,
}

#[derive(Clone)]
pub struct SessionStore {
    sessions_dir: PathBuf,
    store_key: [u8; 32],
}

impl SessionStore {
    pub fn new(data_dir: &Path, store_key: [u8; 32]) -> Result<Self, String> {
        let sessions_dir = data_dir.join(SESSIONS_DIR_NAME);
        std::fs::create_dir_all(&sessions_dir).map_err(|e| {
            format!(
                "Failed to create private session store '{}': {e}",
                sessions_dir.display()
            )
        })?;
        Ok(Self {
            sessions_dir,
            store_key,
        })
    }

    pub fn sessions_dir(&self) -> &Path {
        &self.sessions_dir
    }

    fn session_path(&self, session_id: &str) -> Result<PathBuf, String> {
        let parsed = Uuid::parse_str(session_id)
            .map_err(|_| format!("Invalid session UUID '{session_id}'"))?;
        Ok(self.sessions_dir.join(format!("{parsed}.session.json")))
    }

    pub fn save(&self, session: &StoredSession) -> Result<(), String> {
        let path = self.session_path(&session.session_id)?;
        let payload_json = serde_json::to_string(session)
            .map_err(|e| format!("Failed to serialize session {}: {e}", session.session_id))?;
        let mac = blake3::keyed_hash(&self.store_key, payload_json.as_bytes());
        let env = SignedEnvelope {
            version: ENVELOPE_VERSION,
            payload_json,
            mac_hex: bytes_to_hex(mac.as_bytes()),
        };
        let encoded = serde_json::to_vec(&env)
            .map_err(|e| format!("Failed to encode session envelope: {e}"))?;

        let tmp_path = path.with_extension("session.tmp");
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("Failed to open '{}': {e}", tmp_path.display()))?;
        f.write_all(&encoded)
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("Failed to write '{}': {e}", tmp_path.display()))?;
        drop(f);
        std::fs::rename(&tmp_path, &path)
            .map_err(|e| format!("Failed to finalize '{}': {e}", path.display()))?;
        Ok(())
    }

    pub fn load(&self, session_id: &str) -> Result<Option<StoredSession>, String> {
        let path = self.session_path(session_id)?;
        let file = match File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("Failed to open session file: {e}")),
        };

        let mut buf = Vec::new();
        file.take(MAX_SESSION_FILE_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("Failed to read session file: {e}"))?;
        if (buf.len() as u64) > MAX_SESSION_FILE_BYTES {
            return Err("Session metadata file exceeds maximum allowed size".to_string());
        }

        let env: SignedEnvelope = serde_json::from_slice(&buf)
            .map_err(|e| format!("Malformed session envelope: {e}"))?;
        if env.version != ENVELOPE_VERSION {
            return Err(format!("Unsupported session store version {}", env.version));
        }

        let expected_mac_bytes = hex_to_bytes::<32>(&env.mac_hex)?;
        let expected_hash = blake3::Hash::from_bytes(expected_mac_bytes);
        let actual_hash = blake3::keyed_hash(&self.store_key, env.payload_json.as_bytes());
        // blake3::Hash PartialEq uses constant-time equality internally.
        if actual_hash != expected_hash {
            return Err("Session metadata MAC verification failed".to_string());
        }

        let session: StoredSession = serde_json::from_str(&env.payload_json)
            .map_err(|e| format!("Corrupt session payload JSON: {e}"))?;
        if session.session_id != session_id {
            return Err("Session ID inside payload does not match filename".to_string());
        }
        Ok(Some(session))
    }

    pub fn delete(&self, session_id: &str) {
        if let Ok(path) = self.session_path(session_id) {
            let _ = std::fs::remove_file(path);
        }
    }

    pub fn prune_expired(&self, max_age_secs: u64) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let Ok(entries) = std::fs::read_dir(&self.sessions_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let Some(sid) = name.strip_suffix(".session.json") else {
                continue;
            };
            match self.load(sid) {
                Ok(Some(s)) if now.saturating_sub(s.updated_at_unix) > max_age_secs => {
                    let _ = std::fs::remove_file(&path);
                }
                Err(_) => {
                    // Remove corrupt/untrusted entries from the private store
                    let _ = std::fs::remove_file(&path);
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_session(sid: &str) -> StoredSession {
        StoredSession {
            session_id: sid.to_string(),
            peer_pubkey_hex: "aa".repeat(32),
            peer_ip: "192.168.1.50".to_string(),
            sender_name: "SenderPC".to_string(),
            resume_token_hash_hex: "bb".repeat(32),
            save_dir: PathBuf::from(r"C:\Users\Test\Downloads"),
            negotiated_chunk_size: 512 * 1024,
            block_size: 16 * 1024 * 1024,
            files: vec![
                FileManifestEntry {
                    index: 0,
                    relative_path: "a.bin".to_string(),
                    size: 32 * 1024 * 1024,
                    modified_unix: 100,
                },
                FileManifestEntry {
                    index: 1,
                    relative_path: "sub/b.txt".to_string(),
                    size: 128,
                    modified_unix: 101,
                },
            ],
            completed_files: HashMap::new(),
            completed_bytes: 0,
            file_block_hashes: HashMap::from([(0, vec![[0x11; 32]])]),
            created_at_unix: 1000,
            updated_at_unix: 1005,
        }
    }

    #[test]
    fn save_load_and_tamper_detection() {
        let dir = std::env::temp_dir().join(format!("ft-store-test-{}", Uuid::new_v4()));
        let store = SessionStore::new(&dir, [0x42; 32]).unwrap();
        let sid = Uuid::new_v4().to_string();
        let sess = sample_session(&sid);

        store.save(&sess).unwrap();
        let loaded = store.load(&sid).unwrap().unwrap();
        assert_eq!(loaded.files.len(), 2);
        assert_eq!(loaded.file_block_hashes.get(&0).unwrap().len(), 1);

        // Tamper with the stored JSON and ensure MAC rejects it
        let path = store.session_path(&sid).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        let tampered = raw.replace("SenderPC", "EvilPC");
        std::fs::write(&path, tampered).unwrap();
        assert!(store.load(&sid).is_err());

        // Reject path traversal session IDs
        assert!(store.load("../evil").is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
