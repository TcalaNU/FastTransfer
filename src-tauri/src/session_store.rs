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
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::crypto::{bytes_to_hex, hex_to_bytes};
use crate::protocol::FileManifestEntry;

const SESSIONS_DIR_NAME: &str = "sessions";
const ENVELOPE_VERSION: u32 = 2;
const MAX_SESSION_FILE_BYTES: u64 = 32 * 1024 * 1024;
const STALE_TMP_AGE_SECS: u64 = 60 * 60;
pub const DEFAULT_SESSION_TTL_SECS: u64 = 24 * 60 * 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredSession {
    pub session_id: String,
    pub peer_pubkey_hex: String,
    pub sender_name: String,
    pub resume_token_hash_hex: String,
    pub save_dir: PathBuf,
    pub negotiated_chunk_size: u32,
    pub block_size: u32,
    pub files: Vec<FileManifestEntry>,
    #[serde(with = "hex_hash_map")]
    pub completed_files: HashMap<u32, [u8; 32]>,
    pub completed_bytes: u64,
    /// Per-file list of verified consecutive `block_size` (16 MiB) block digests.
    #[serde(with = "hex_hash_vec_map")]
    pub file_block_hashes: HashMap<u32, Vec<[u8; 32]>>,
    pub created_at_unix: u64,
    pub updated_at_unix: u64,
}

mod hex_hash_map {
    use super::*;
    use serde::ser::SerializeMap;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S>(map: &HashMap<u32, [u8; 32]>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut ser_map = serializer.serialize_map(Some(map.len()))?;
        for (k, v) in map {
            ser_map.serialize_entry(k, &bytes_to_hex(v))?;
        }
        ser_map.end()
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<HashMap<u32, [u8; 32]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw: HashMap<u32, String> = HashMap::deserialize(deserializer)?;
        let mut out = HashMap::with_capacity(raw.len());
        for (k, hex) in raw {
            let bytes = hex_to_bytes::<32>(&hex).map_err(serde::de::Error::custom)?;
            out.insert(k, bytes);
        }
        Ok(out)
    }
}

mod hex_hash_vec_map {
    use super::*;
    use serde::ser::{SerializeMap, SerializeSeq};
    use serde::{Deserializer, Serializer};

    struct HexHashes<'a>(&'a [[u8; 32]]);

    impl Serialize for HexHashes<'_> {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
            for h in self.0 {
                seq.serialize_element(&bytes_to_hex(h))?;
            }
            seq.end()
        }
    }

    struct Hex32([u8; 32]);

    impl<'de> Deserialize<'de> for Hex32 {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: Deserializer<'de>,
        {
            let hex = String::deserialize(deserializer)?;
            let bytes = hex_to_bytes::<32>(&hex).map_err(serde::de::Error::custom)?;
            Ok(Self(bytes))
        }
    }

    pub fn serialize<S>(
        map: &HashMap<u32, Vec<[u8; 32]>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut ser_map = serializer.serialize_map(Some(map.len()))?;
        for (k, v) in map {
            ser_map.serialize_entry(k, &HexHashes(v))?;
        }
        ser_map.end()
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<HashMap<u32, Vec<[u8; 32]>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw: HashMap<u32, Vec<Hex32>> = HashMap::deserialize(deserializer)?;
        let mut out = HashMap::with_capacity(raw.len());
        for (k, hashes) in raw {
            out.insert(k, hashes.into_iter().map(|h| h.0).collect());
        }
        Ok(out)
    }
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
    save_lock: Arc<Mutex<()>>,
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
            save_lock: Arc::new(Mutex::new(())),
        })
    }

    fn session_path(&self, session_id: &str) -> Result<PathBuf, String> {
        let parsed = Uuid::parse_str(session_id)
            .map_err(|_| format!("Invalid session UUID '{session_id}'"))?;
        Ok(self.sessions_dir.join(format!("{parsed}.session.json")))
    }

    pub fn save(&self, session: &StoredSession) -> Result<(), String> {
        let parsed = Uuid::parse_str(&session.session_id)
            .map_err(|_| format!("Invalid session UUID '{}'", session.session_id))?;
        let path = self.sessions_dir.join(format!("{parsed}.session.json"));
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
        if (encoded.len() as u64) > MAX_SESSION_FILE_BYTES {
            return Err("Session metadata exceeds maximum allowed size".to_string());
        }

        let tmp_path = self
            .sessions_dir
            .join(format!("{parsed}.{}.session.tmp", Uuid::new_v4()));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.share_mode(0);
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("Failed to open '{}': {e}", tmp_path.display()))?;
        if let Err(e) = f.write_all(&encoded).and_then(|_| f.sync_all()) {
            drop(f);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("Failed to write '{}': {e}", tmp_path.display()));
        }
        drop(f);
        if let Err(e) = rename_with_retry(&tmp_path, &path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("Failed to finalize '{}': {e}", path.display()));
        }
        Ok(())
    }

    pub async fn save_async(&self, session: StoredSession) -> Result<(), String> {
        let _guard = self.save_lock.lock().await;
        let store = self.clone();
        tokio::task::spawn_blocking(move || store.save(&session))
            .await
            .map_err(|e| format!("Session save task failed: {e}"))?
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

    pub async fn load_async(&self, session_id: &str) -> Result<Option<StoredSession>, String> {
        let _guard = self.save_lock.lock().await;
        let store = self.clone();
        let sid = session_id.to_string();
        tokio::task::spawn_blocking(move || store.load(&sid))
            .await
            .map_err(|e| format!("Session load task failed: {e}"))?
    }

    pub fn delete(&self, session_id: &str) {
        if let Ok(path) = self.session_path(session_id) {
            let _ = std::fs::remove_file(path);
        }
    }

    pub async fn delete_async(&self, session_id: &str) {
        let _guard = self.save_lock.lock().await;
        let store = self.clone();
        let sid = session_id.to_string();
        let _ = tokio::task::spawn_blocking(move || store.delete(&sid)).await;
    }

    pub fn prune_expired(&self, max_age_secs: u64) {
        let now_time = SystemTime::now();
        let now = now_time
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
            if name.ends_with(".session.tmp") {
                let is_stale = entry
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|mt| now_time.duration_since(mt).ok())
                    .map(|age| age.as_secs() > STALE_TMP_AGE_SECS)
                    .unwrap_or(false);
                if is_stale {
                    let _ = std::fs::remove_file(&path);
                }
                continue;
            }
            let Some(sid) = name.strip_suffix(".session.json") else {
                continue;
            };
            match self.load(sid) {
                Ok(Some(s)) if now.saturating_sub(s.updated_at_unix) > max_age_secs => {
                    let _ = std::fs::remove_file(&path);
                    cleanup_orphaned_part_files(&s.save_dir, &s.session_id);
                }
                Err(_) => {
                    // Remove corrupt/untrusted entries from the private store
                    let _ = std::fs::remove_file(&path);
                }
                _ => {}
            }
        }
    }

    pub async fn prune_expired_async(&self, max_age_secs: u64) {
        let _guard = self.save_lock.lock().await;
        let store = self.clone();
        let _ = tokio::task::spawn_blocking(move || store.prune_expired(max_age_secs)).await;
    }
}

fn cleanup_orphaned_part_files(save_dir: &Path, session_id: &str) {
    let Ok(parsed) = Uuid::parse_str(session_id) else {
        return;
    };
    let hex32 = parsed.simple().to_string();
    let prefix32 = format!("{hex32}_");
    let prefix12 = format!("{}_", &hex32[..12]);
    let staging_dir = save_dir.join(".ft-tmp");
    let is_real_dir = std::fs::symlink_metadata(&staging_dir)
        .map(|m| m.is_dir() && !m.file_type().is_symlink())
        .unwrap_or(false);
    if !is_real_dir {
        return;
    }
    let Ok(entries) = std::fs::read_dir(&staging_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if fname.ends_with(".part")
            && (fname.starts_with(&prefix32) || fname.starts_with(&prefix12))
        {
            let _ = std::fs::remove_file(&p);
        }
    }
}

fn rename_with_retry(from: &Path, to: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        const BACKOFF_MS: [u64; 5] = [0, 25, 50, 100, 200];
        let mut last_err = None;
        for (attempt, delay_ms) in BACKOFF_MS.iter().enumerate() {
            if *delay_ms > 0 {
                std::thread::sleep(std::time::Duration::from_millis(*delay_ms));
            }
            match std::fs::rename(from, to) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    let retryable = matches!(e.raw_os_error(), Some(5) | Some(32));
                    if !retryable || attempt + 1 == BACKOFF_MS.len() {
                        return Err(e);
                    }
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| std::io::Error::other("rename retry exhausted")))
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(from, to)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn sample_session(sid: &str) -> StoredSession {
        StoredSession {
            session_id: sid.to_string(),
            peer_pubkey_hex: "aa".repeat(32),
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
            completed_files: HashMap::from([(1, [0x22; 32])]),
            completed_bytes: 128,
            file_block_hashes: HashMap::from([(0, vec![[0x11; 32]])]),
            created_at_unix: 1000,
            updated_at_unix: 1005,
        }
    }

    #[test]
    fn save_load_hex_encoding_and_tamper_detection() {
        let dir = std::env::temp_dir().join(format!("ft-store-test-{}", Uuid::new_v4()));
        let store = SessionStore::new(&dir, [0x42; 32]).unwrap();
        let sid = Uuid::new_v4().to_string();
        let sess = sample_session(&sid);

        store.save(&sess).unwrap();

        // Verify compact 64-char hex encoding rather than JSON integer arrays
        let path = store.session_path(&sid).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        let env: SignedEnvelope = serde_json::from_str(&raw).unwrap();
        assert_eq!(env.version, 2);
        assert!(env.payload_json.contains(&"11".repeat(32)));
        assert!(env.payload_json.contains(&"22".repeat(32)));
        assert!(!env.payload_json.contains("[17,17,"));

        let loaded = store.load(&sid).unwrap().unwrap();
        assert_eq!(loaded.files.len(), 2);
        assert_eq!(loaded.completed_files.get(&1), Some(&[0x22; 32]));
        assert_eq!(
            loaded.file_block_hashes.get(&0).unwrap(),
            &vec![[0x11; 32]]
        );

        // Tamper with the stored JSON and ensure MAC rejects it
        let tampered = raw.replace("SenderPC", "EvilPC");
        std::fs::write(&path, tampered).unwrap();
        assert!(store.load(&sid).is_err());

        // Reject path traversal session IDs
        assert!(store.load("../evil").is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn async_wrappers_and_prune_stale_tmp_and_part_files() {
        let dir = std::env::temp_dir().join(format!("ft-store-prune-{}", Uuid::new_v4()));
        let save_dir = dir.join("downloads");
        let staging_dir = save_dir.join(".ft-tmp");
        std::fs::create_dir_all(&staging_dir).unwrap();

        let store = SessionStore::new(&dir, [0x77; 32]).unwrap();
        let expired_sid = Uuid::new_v4();
        let active_sid = Uuid::new_v4();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let mut expired = sample_session(&expired_sid.to_string());
        expired.save_dir = save_dir.clone();
        expired.updated_at_unix = now.saturating_sub(120);
        store.save_async(expired).await.unwrap();

        let mut active = sample_session(&active_sid.to_string());
        active.save_dir = save_dir.clone();
        active.updated_at_unix = now;
        store.save_async(active).await.unwrap();

        // Create orphaned .part files for expired session (both 32-hex and 12-hex formats)
        // plus an active session .part file that must be preserved.
        let expired_hex32 = expired_sid.simple().to_string();
        let active_hex32 = active_sid.simple().to_string();
        let orphan_part_32 = staging_dir.join(format!("{expired_hex32}_0.part"));
        let orphan_part_12 = staging_dir.join(format!("{}_1.part", &expired_hex32[..12]));
        let keep_part = staging_dir.join(format!("{active_hex32}_0.part"));
        std::fs::write(&orphan_part_32, b"orphan32").unwrap();
        std::fs::write(&orphan_part_12, b"orphan12").unwrap();
        std::fs::write(&keep_part, b"keep").unwrap();

        // Create one stale .session.tmp (> 1h old) and one fresh .session.tmp
        let stale_tmp = store.sessions_dir.join("stale.1.session.tmp");
        let fresh_tmp = store.sessions_dir.join("fresh.2.session.tmp");
        {
            let f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&stale_tmp)
                .unwrap();
            f.set_modified(SystemTime::now() - Duration::from_secs(7200))
                .unwrap();
        }
        std::fs::write(&fresh_tmp, b"fresh").unwrap();

        store.prune_expired_async(60).await;

        assert!(store.load_async(&expired_sid.to_string()).await.unwrap().is_none());
        assert!(store.load_async(&active_sid.to_string()).await.unwrap().is_some());
        assert!(!orphan_part_32.exists());
        assert!(!orphan_part_12.exists());
        assert!(keep_part.exists());
        assert!(!stale_tmp.exists());
        assert!(fresh_tmp.exists());

        store.delete_async(&active_sid.to_string()).await;
        assert!(store.load_async(&active_sid.to_string()).await.unwrap().is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
