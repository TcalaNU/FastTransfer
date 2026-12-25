//! Persistent device identity, mutual TLS 1.3 transport security, and BLAKE3 block-root helpers.
//!
//! FastTransfer v3 — by TcalaNU (https://github.com/TcalaNU)

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair as RingKeyPair, UnparsedPublicKey, ED25519};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
#[allow(deprecated)]
use rustls::crypto::ring::default_provider;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

static RING_PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();

fn ring_provider() -> &'static Arc<CryptoProvider> {
    #[allow(deprecated)]
    RING_PROVIDER.get_or_init(|| Arc::new(default_provider()))
}

const APP_DATA_DIR_NAME: &str = "com.fasttransfer.app";
const IDENTITY_FILE_NAME: &str = "identity.key";
const STORE_KEY_FILE_NAME: &str = "store.key";
const LOCK_FILE_NAME: &str = "instance.lock";

/// RFC 8410 Ed25519 SubjectPublicKeyInfo fixed 12-byte DER header followed by 32-byte key.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

#[derive(Clone)]
pub struct DeviceIdentity {
    pub device_id: String,
    pub pubkey: [u8; 32],
    pub pubkey_hex: String,
    pub store_key: [u8; 32],
    pub data_dir: PathBuf,
    pub ephemeral_data_dir: bool,
    pkcs8_der: Vec<u8>,
    key_pair: Arc<Ed25519KeyPair>,
    cert_der: CertificateDer<'static>,
    _instance_lock: Option<Arc<File>>,
}

impl std::fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceIdentity")
            .field("device_id", &self.device_id)
            .field("pubkey_hex", &self.pubkey_hex)
            .field("data_dir", &self.data_dir)
            .field("ephemeral_data_dir", &self.ephemeral_data_dir)
            .finish()
    }
}

impl DeviceIdentity {
    /// Loads or generates persistent device identity & store MAC key.
    /// Supports `FASTTRANSFER_DATA_DIR` override and falls back to an ephemeral
    /// in-memory identity if another instance holds the profile lock (2-instance local testing).
    pub fn load_or_create() -> Result<Self, String> {
        let base_dir = resolve_app_data_dir()?;
        Self::load_or_create_in(base_dir)
    }

    pub fn load_or_create_in(base_dir: PathBuf) -> Result<Self, String> {
        std::fs::create_dir_all(&base_dir)
            .map_err(|e| format!("Failed to create app data dir '{}': {e}", base_dir.display()))?;

        // Try acquiring exclusive instance lock; if another instance on the same profile
        // already holds it, generate a clean ephemeral identity so 2-instance testing works.
        if let Some(lock_file) = try_acquire_instance_lock(&base_dir.join(LOCK_FILE_NAME)) {
            let id_path = base_dir.join(IDENTITY_FILE_NAME);
            let pkcs8_der = load_or_generate_pkcs8(&id_path)?;
            let store_key = load_or_generate_store_key(&base_dir.join(STORE_KEY_FILE_NAME))?;
            Self::from_pkcs8(
                pkcs8_der,
                store_key,
                base_dir,
                false,
                Some(Arc::new(lock_file)),
            )
        } else {
            let rng = SystemRandom::new();
            let doc = Ed25519KeyPair::generate_pkcs8(&rng)
                .map_err(|_| "Failed to generate ephemeral Ed25519 keypair".to_string())?;
            let store_key = random_bytes_32()?;
            let temp_dir = std::env::temp_dir()
                .join("FastTransfer")
                .join(format!("inst-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&temp_dir).map_err(|e| {
                format!(
                    "Failed to create ephemeral instance dir '{}': {e}",
                    temp_dir.display()
                )
            })?;
            Self::from_pkcs8(doc.as_ref().to_vec(), store_key, temp_dir, true, None)
        }
    }

    fn from_pkcs8(
        pkcs8_der: Vec<u8>,
        store_key: [u8; 32],
        data_dir: PathBuf,
        ephemeral_data_dir: bool,
        instance_lock: Option<Arc<File>>,
    ) -> Result<Self, String> {
        let key_pair = Ed25519KeyPair::from_pkcs8(&pkcs8_der)
            .map_err(|_| "Invalid persisted Ed25519 PKCS#8 key".to_string())?;
        let pub_slice = key_pair.public_key().as_ref();
        if pub_slice.len() != 32 {
            return Err("Unexpected Ed25519 public key length".to_string());
        }
        let mut pubkey = [0u8; 32];
        pubkey.copy_from_slice(pub_slice);
        let pubkey_hex = bytes_to_hex(&pubkey);

        let id_digest = blake3::hash(&pubkey);
        let device_id = bytes_to_hex(&id_digest.as_bytes()[..16]);

        let priv_key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_der.clone()));
        let rcgen_kp = KeyPair::from_der_and_sign_algo(&priv_key_der, &PKCS_ED25519)
            .map_err(|e| format!("Failed to load Ed25519 key into rcgen: {e}"))?;

        let mut params = CertificateParams::new(vec!["fasttransfer.local".to_string()])
            .map_err(|e| format!("Failed to create cert params: {e}"))?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, &device_id);
        let cert = params
            .self_signed(&rcgen_kp)
            .map_err(|e| format!("Failed to self-sign device certificate: {e}"))?;
        let cert_der: CertificateDer<'static> = cert.der().clone();

        Ok(Self {
            device_id,
            pubkey,
            pubkey_hex,
            store_key,
            data_dir,
            ephemeral_data_dir,
            pkcs8_der,
            key_pair: Arc::new(key_pair),
            cert_der,
            _instance_lock: instance_lock,
        })
    }

    pub fn cleanup_ephemeral_dir(&self) {
        if self.ephemeral_data_dir {
            let _ = std::fs::remove_dir_all(&self.data_dir);
        }
    }

    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        let sig = self.key_pair.sign(msg);
        let mut out = [0u8; 64];
        out.copy_from_slice(sig.as_ref());
        out
    }

    pub fn build_tls_acceptor(&self) -> Result<TlsAcceptor, String> {
        let provider = Arc::clone(ring_provider());
        let client_verifier = Arc::new(Ed25519ClientVerifier);
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.pkcs8_der.clone()));
        let config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| format!("Failed to configure TLS 1.3 server versions: {e}"))?
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(vec![self.cert_der.clone()], key)
            .map_err(|e| format!("Failed to configure TLS server cert: {e}"))?;
        Ok(TlsAcceptor::from(Arc::new(config)))
    }

    pub fn build_tls_connector(&self, expected_pubkey: [u8; 32]) -> Result<TlsConnector, String> {
        let provider = Arc::clone(ring_provider());
        let server_verifier = Arc::new(Ed25519ServerVerifier { expected_pubkey });
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.pkcs8_der.clone()));
        let config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| format!("Failed to configure TLS 1.3 client versions: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(server_verifier)
            .with_client_auth_cert(vec![self.cert_der.clone()], key)
            .map_err(|e| format!("Failed to configure TLS client cert: {e}"))?;
        Ok(TlsConnector::from(Arc::new(config)))
    }
}

pub fn verify_ed25519_signature(pubkey: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
    if sig.len() != 64 {
        return false;
    }
    UnparsedPublicKey::new(&ED25519, pubkey)
        .verify(msg, sig)
        .is_ok()
}

pub fn device_id_from_pubkey(pubkey: &[u8; 32]) -> String {
    let digest = blake3::hash(pubkey);
    bytes_to_hex(&digest.as_bytes()[..16])
}

pub fn random_bytes_32() -> Result<[u8; 32], String> {
    let rng = SystemRandom::new();
    let mut out = [0u8; 32];
    rng.fill(&mut out)
        .map_err(|_| "CSPRNG failure generating 32 random bytes".to_string())?;
    Ok(out)
}

pub fn random_token_hex_bytes(num_bytes: usize) -> Result<String, String> {
    if num_bytes == 0 {
        return Err("Token byte length must be greater than zero".to_string());
    }
    let rng = SystemRandom::new();
    let mut bytes = vec![0u8; num_bytes];
    rng.fill(&mut bytes)
        .map_err(|_| format!("CSPRNG failure generating {num_bytes} random bytes"))?;
    Ok(bytes_to_hex(&bytes))
}

pub fn random_token_hex() -> Result<String, String> {
    random_token_hex_bytes(32)
}

pub fn generate_qr_svg_data_url(text: &str) -> Result<String, String> {
    use std::fmt::Write as _;

    const QUIET_ZONE: usize = 4;
    let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::M)
        .map_err(|e| format!("Failed to encode QR code: {e}"))?;
    let width = code.width();
    let total = width + QUIET_ZONE * 2;
    let colors = code.to_colors();

    let mut path_d = String::with_capacity(colors.len() * 12);
    for (idx, color) in colors.into_iter().enumerate() {
        if matches!(color, qrcode::Color::Dark) {
            let x = (idx % width) + QUIET_ZONE;
            let y = (idx / width) + QUIET_ZONE;
            let _ = write!(path_d, "M{x} {y}h1v1h-1z");
        }
    }

    let svg = format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total} {total}" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="#ffffff"/><path fill="#0f172a" d="{path_d}"/></svg>"##
    );
    let encoded = percent_encoding::utf8_percent_encode(&svg, percent_encoding::NON_ALPHANUMERIC);
    Ok(format!("data:image/svg+xml;charset=utf-8,{encoded}"))
}

pub fn tls_server_name() -> ServerName<'static> {
    ServerName::try_from("fasttransfer.local").expect("static valid DNS name")
}

/// Creates a domain-separated BLAKE3 hasher for block `block_index`.
pub fn new_block_hasher(block_index: u64) -> blake3::Hasher {
    let mut hasher = blake3::Hasher::new_derive_key("FastTransfer-v3-Block-Digest");
    hasher.update(&block_index.to_be_bytes());
    hasher
}

/// Computes the domain-separated BLAKE3 digest for a single block `block_index`.
pub fn blake3_block_digest(block_index: u64, data: &[u8]) -> [u8; 32] {
    let mut hasher = new_block_hasher(block_index);
    hasher.update(data);
    *hasher.finalize().as_bytes()
}

/// Computes the deterministic 2-level BLAKE3 Block-Root digest for a complete file.
/// Allows O(1) resume verification of the tail block without re-reading multi-GB prefixes.
pub fn compute_file_block_root(
    file_size: u64,
    block_size: u32,
    block_hashes: &[[u8; 32]],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("FastTransfer-v3-File-BlockRoot");
    hasher.update(&file_size.to_be_bytes());
    hasher.update(&block_size.to_be_bytes());
    hasher.update(&(block_hashes.len() as u64).to_be_bytes());
    for h in block_hashes {
        hasher.update(h);
    }
    *hasher.finalize().as_bytes()
}

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_to_bytes<const N: usize>(hex: &str) -> Result<[u8; N], String> {
    let bytes = hex.as_bytes();
    if bytes.len() != N * 2 {
        return Err(format!("Expected {} hex chars, got {}", N * 2, bytes.len()));
    }
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("Invalid hex character".to_string()),
    }
}

// ---------------------------------------------------------------------------
// Custom TLS 1.3 Certificate Verifiers (Ed25519 SPKI Pinning)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct Ed25519ServerVerifier {
    expected_pubkey: [u8; 32],
}

impl ServerCertVerifier for Ed25519ServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if !intermediates.is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ));
        }
        let actual_pk = extract_ed25519_pubkey_from_cert(end_entity).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        if !constant_time_eq(&actual_pk, &self.expected_pubkey) {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOfferedOrEnabled,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadSignature,
            ));
        }
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &ring_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

#[derive(Debug)]
struct Ed25519ClientVerifier;

impl ClientCertVerifier for Ed25519ClientVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if !intermediates.is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ));
        }
        extract_ed25519_pubkey_from_cert(end_entity).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOfferedOrEnabled,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadSignature,
            ));
        }
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &ring_provider().signature_verification_algorithms,
        )
    }

    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }
}

/// Strictly parses ASN.1 DER X.509 Certificate -> TBSCertificate -> SubjectPublicKeyInfo
/// and extracts the 32-byte RFC 8410 Ed25519 public key.
pub fn extract_ed25519_pubkey_from_cert(cert: &CertificateDer<'_>) -> Result<[u8; 32], String> {
    let (cert_tag, cert_body, rest) = read_der_tlv(cert.as_ref())?;
    if cert_tag != 0x30 || !rest.is_empty() {
        return Err("Invalid outer X.509 certificate SEQUENCE".to_string());
    }

    let (tbs_tag, tbs_body, _) = read_der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return Err("Invalid TBSCertificate SEQUENCE".to_string());
    }

    let mut cur = tbs_body;
    // Optional explicit [0] version
    if cur.first().copied() == Some(0xA0) {
        let (_, _, next) = read_der_tlv(cur)?;
        cur = next;
    }

    // serialNumber (INTEGER 0x02), signature (SEQUENCE 0x30), issuer (SEQUENCE 0x30),
    // validity (SEQUENCE 0x30), subject (SEQUENCE 0x30)
    let expected_tags = [0x02u8, 0x30, 0x30, 0x30, 0x30];
    for expected in expected_tags {
        let (tag, _, next) = read_der_tlv(cur)?;
        if tag != expected {
            return Err(format!("Unexpected TBSCertificate field tag 0x{tag:02x}"));
        }
        cur = next;
    }

    // Field #7: SubjectPublicKeyInfo (SEQUENCE 0x30)
    let (spki_tag, spki_body, _) = read_der_tlv(cur)?;
    if spki_tag != 0x30 {
        return Err("Invalid SubjectPublicKeyInfo SEQUENCE".to_string());
    }
    let spki_total_len = cur.len() - cur.len().saturating_sub(spki_body.len() + der_header_len(cur)?);
    let spki_full = &cur[..spki_total_len];
    if spki_full.len() != 44 || !spki_full.starts_with(&ED25519_SPKI_PREFIX) {
        return Err("Certificate does not contain an RFC 8410 Ed25519 SPKI".to_string());
    }

    let mut out = [0u8; 32];
    out.copy_from_slice(&spki_full[12..44]);
    Ok(out)
}

fn der_header_len(input: &[u8]) -> Result<usize, String> {
    if input.len() < 2 {
        return Err("Truncated DER header".to_string());
    }
    let len_byte = input[1];
    if len_byte & 0x80 == 0 {
        Ok(2)
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return Err("Invalid DER length encoding".to_string());
        }
        Ok(2 + num_octets)
    }
}

fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    if input.len() < 2 {
        return Err("Truncated DER TLV".to_string());
    }
    let tag = input[0];
    let hdr_len = der_header_len(input)?;
    let content_len = if input[1] & 0x80 == 0 {
        input[1] as usize
    } else {
        let mut len = 0usize;
        for &b in &input[2..hdr_len] {
            len = (len << 8) | (b as usize);
        }
        len
    };
    let end = hdr_len
        .checked_add(content_len)
        .ok_or_else(|| "DER length overflow".to_string())?;
    if end > input.len() {
        return Err("DER TLV extends beyond input slice".to_string());
    }
    Ok((tag, &input[hdr_len..end], &input[end..]))
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    constant_time_eq(a, b)
}

// ---------------------------------------------------------------------------
// Key Persistence Helpers
// ---------------------------------------------------------------------------

fn resolve_app_data_dir() -> Result<PathBuf, String> {
    if let Some(override_dir) = std::env::var_os("FASTTRANSFER_DATA_DIR") {
        let p = PathBuf::from(override_dir);
        if !p.as_os_str().is_empty() {
            return Ok(p);
        }
    }

    #[cfg(windows)]
    {
        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(local_app_data).join(APP_DATA_DIR_NAME));
        }
        if let Some(profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(profile)
                .join("AppData")
                .join("Local")
                .join(APP_DATA_DIR_NAME));
        }
    }

    #[cfg(not(windows))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(xdg).join(APP_DATA_DIR_NAME));
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(home)
                .join(".local")
                .join("share")
                .join(APP_DATA_DIR_NAME));
        }
    }

    Err("Cannot determine local app data directory for persistent device identity".to_string())
}

fn try_acquire_instance_lock(lock_path: &Path) -> Option<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.share_mode(0);
    }
    opts.open(lock_path).ok()
}

fn load_or_generate_pkcs8(path: &Path) -> Result<Vec<u8>, String> {
    if let Ok(bytes) = std::fs::read(path) {
        if Ed25519KeyPair::from_pkcs8(&bytes).is_ok() {
            return Ok(bytes);
        }
    }

    let rng = SystemRandom::new();
    let doc = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| "Failed to generate persistent Ed25519 identity".to_string())?;
    write_private_file_atomic(path, doc.as_ref())?;
    Ok(doc.as_ref().to_vec())
}

fn load_or_generate_store_key(path: &Path) -> Result<[u8; 32], String> {
    if let Ok(bytes) = std::fs::read(path) {
        if bytes.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            return Ok(key);
        }
    }

    let key = random_bytes_32()?;
    write_private_file_atomic(path, &key)?;
    Ok(key)
}

fn write_private_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp_path = path.with_extension("tmp");
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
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
        .map_err(|e| format!("Failed to create '{}': {e}", tmp_path.display()))?;
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("Failed to write '{}': {e}", tmp_path.display()))?;
    drop(f);
    std::fs::rename(&tmp_path, path)
        .map_err(|e| format!("Failed to persist '{}': {e}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    #[test]
    fn identity_cert_roundtrip_and_spki_extraction() {
        let dir = std::env::temp_dir().join(format!("ft-test-id-{}", uuid::Uuid::new_v4()));
        let id = DeviceIdentity::load_or_create_in(dir.clone()).unwrap();
        let extracted = extract_ed25519_pubkey_from_cert(&id.cert_der).unwrap();
        assert_eq!(extracted, id.pubkey);
        assert_eq!(id.device_id, device_id_from_pubkey(&id.pubkey));

        let msg = b"test-beacon";
        let sig = id.sign(msg);
        assert!(verify_ed25519_signature(&id.pubkey, msg, &sig));
        assert!(!verify_ed25519_signature(&id.pubkey, b"tampered", &sig));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mtls_handshake_pins_pubkey_and_rejects_mitm() {
        let dir_a = std::env::temp_dir().join(format!("ft-tls-a-{}", uuid::Uuid::new_v4()));
        let dir_b = std::env::temp_dir().join(format!("ft-tls-b-{}", uuid::Uuid::new_v4()));
        let id_a = DeviceIdentity::load_or_create_in(dir_a.clone()).unwrap();
        let id_b = DeviceIdentity::load_or_create_in(dir_b.clone()).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = id_b.build_tls_acceptor().unwrap();

        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let peer_cert = tls.get_ref().1.peer_certificates().unwrap()[0].clone();
            let pk = extract_ed25519_pubkey_from_cert(&peer_cert).unwrap();
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await.unwrap();
            tls.write_all(&buf).await.unwrap();
            pk
        });

        // Wrong pinned key must fail handshake
        let wrong_connector = id_a.build_tls_connector(id_a.pubkey).unwrap();
        let tcp_wrong = TcpStream::connect(addr).await.unwrap();
        assert!(wrong_connector
            .connect(tls_server_name(), tcp_wrong)
            .await
            .is_err());

        //Wait: server task accepted tcp_wrong and failed; let's test success on fresh listener
        drop(srv);
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let acceptor2 = id_b.build_tls_acceptor().unwrap();
        let srv2 = tokio::spawn(async move {
            let (tcp, _) = listener2.accept().await.unwrap();
            let mut tls = acceptor2.accept(tcp).await.unwrap();
            let peer_cert = tls.get_ref().1.peer_certificates().unwrap()[0].clone();
            let pk = extract_ed25519_pubkey_from_cert(&peer_cert).unwrap();
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await.unwrap();
            tls.write_all(&buf).await.unwrap();
            pk
        });

        let ok_connector = id_a.build_tls_connector(id_b.pubkey).unwrap();
        let tcp_ok = TcpStream::connect(addr2).await.unwrap();
        let mut tls_ok = ok_connector.connect(tls_server_name(), tcp_ok).await.unwrap();
        tls_ok.write_all(b"FTV3").await.unwrap();
        let mut resp = [0u8; 4];
        tls_ok.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"FTV3");
        let seen_pk = srv2.await.unwrap();
        assert_eq!(seen_pk, id_a.pubkey);

        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    #[test]
    fn second_instance_uses_ephemeral_dir_and_cleans_up() {
        let dir = std::env::temp_dir().join(format!("ft-test-ephem-{}", uuid::Uuid::new_v4()));
        let first = DeviceIdentity::load_or_create_in(dir.clone()).unwrap();
        assert!(!first.ephemeral_data_dir);
        assert_eq!(first.data_dir, dir);

        let second = DeviceIdentity::load_or_create_in(dir.clone()).unwrap();
        assert!(second.ephemeral_data_dir);
        assert_ne!(second.data_dir, dir);
        assert_ne!(second.device_id, first.device_id);
        assert!(second.data_dir.exists());

        second.cleanup_ephemeral_dir();
        assert!(!second.data_dir.exists());
        assert!(first.data_dir.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn random_token_and_constant_time_eq_helpers() {
        assert!(random_token_hex_bytes(0).is_err());

        let tok16 = random_token_hex_bytes(16).unwrap();
        assert_eq!(tok16.len(), 32);
        assert!(tok16
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

        let tok32 = random_token_hex().unwrap();
        assert_eq!(tok32.len(), 64);
        assert_ne!(tok16, tok32);

        assert!(constant_time_eq_bytes(b"token-abc", b"token-abc"));
        assert!(!constant_time_eq_bytes(b"token-abc", b"token-abd"));
        assert!(!constant_time_eq_bytes(b"token-abc", b"token-ab"));
    }

    #[test]
    fn qr_svg_data_url_encodes_inline_svg() {
        let data_url = generate_qr_svg_data_url("http://192.168.1.10:45890/#t=abc").unwrap();
        let prefix = "data:image/svg+xml;charset=utf-8,";
        assert!(data_url.starts_with(prefix));

        let decoded = percent_encoding::percent_decode_str(&data_url[prefix.len()..])
            .decode_utf8()
            .unwrap();
        assert!(decoded.starts_with("<svg "));
        assert!(decoded.contains(r#"shape-rendering="crispEdges""#));
        assert!(decoded.contains(r##"<rect width="100%" height="100%" fill="#ffffff"/>"##));
        assert!(decoded.contains(r##"<path fill="#0f172a" d="M"##));
    }
}
