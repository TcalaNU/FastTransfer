//! LAN peer discovery using authenticated mDNS and multi-NIC UDP broadcast.
//!
//! FastTransfer v2 — by TcalaNU (https://github.com/TcalaNU)

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use if_addrs::IfAddr;
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{watch, RwLock};
use tokio::time::{self, Duration};

use crate::crypto::{
    bytes_to_hex, device_id_from_pubkey, hex_to_bytes, verify_ed25519_signature, DeviceIdentity,
};
use crate::protocol::{sanitize_display_name, PROTOCOL_VERSION};

pub const SERVICE_TYPE: &str = "_fasttransfer._tcp.local.";
pub const UDP_BROADCAST_PORT: u16 = 45888;
pub const PEER_TTL_SECS: u64 = 10;

const BEACON_MAGIC: &str = "FTV3_BEACON";
const BEACON_CAPS: &str = "tls13,block-root-v3,text-v1";
const BROADCAST_INTERVAL_SECS: u64 = 2;
const INTERFACE_POLL_INTERVAL_SECS: u64 = 4;
const REAPER_INTERVAL_SECS: u64 = 2;
const MDNS_STALE_CHECK_SECS: u64 = 45;
const MDNS_PROBE_TIMEOUT_MS: u64 = 1500;
const SHUTDOWN_JOIN_TIMEOUT_SECS: u64 = 2;
const MAX_ACTIVE_PEERS: usize = 256;
const MAX_PEER_FIELD_LEN: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerInfo {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub port: u16,
    #[serde(default)]
    pub pubkey_hex: String,
    #[serde(default)]
    pub protocol_version: u16,
    #[serde(default)]
    pub capabilities: Vec<String>,
    pub last_seen_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalDeviceInfo {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub port: u16,
    pub pubkey_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryStatusEvent {
    pub mdns_active: bool,
    pub udp_listening: bool,
    pub udp_degraded: bool,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UdpBeacon {
    magic: String,
    id: String,
    name: String,
    ip: String,
    port: u16,
    #[serde(default)]
    protocol_version: u16,
    #[serde(default)]
    capabilities: Vec<String>,
    #[serde(default)]
    pubkey_hex: String,
    #[serde(default)]
    sig_hex: String,
}

#[derive(Debug, Clone)]
pub struct PeerEntry {
    pub info: PeerInfo,
    pub capabilities: Vec<String>,
    pub mdns_active: bool,
    pub last_udp_seen_unix: Option<u64>,
    pub last_mdns_seen_unix: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerSource {
    Udp,
    Mdns,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LanInterface {
    name: String,
    ip: Ipv4Addr,
    netmask: Ipv4Addr,
    broadcast: Ipv4Addr,
    is_virtual: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct LanInterfaceInfo {
    pub name: String,
    pub ip: String,
    pub is_virtual: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct InterfaceSnapshot {
    local_ip: String,
    ifaces: Vec<LanInterface>,
    targets: Vec<SocketAddr>,
}

pub struct DiscoveryHandle {
    internal_shutdown_tx: watch::Sender<bool>,
    tasks: Vec<tauri::async_runtime::JoinHandle<()>>,
}

impl DiscoveryHandle {
    /// Signals discovery tasks to stop and waits briefly so mDNS sends goodbye packets
    /// before process exit.
    pub async fn shutdown(self) {
        let _ = self.internal_shutdown_tx.send(true);
        let tasks = self.tasks;
        let _ = time::timeout(Duration::from_secs(SHUTDOWN_JOIN_TIMEOUT_SECS), async move {
            for handle in tasks {
                let _ = handle.await;
            }
        })
        .await;
    }
}

#[derive(Clone)]
struct ShutdownSignal {
    external: watch::Receiver<bool>,
    internal: watch::Receiver<bool>,
}

impl ShutdownSignal {
    fn is_shutdown(&self) -> bool {
        *self.external.borrow() || *self.internal.borrow()
    }

    async fn wait_for_shutdown(&mut self) {
        loop {
            if self.is_shutdown() {
                return;
            }
            tokio::select! {
                res = self.external.changed() => {
                    if res.is_err() || *self.external.borrow() {
                        return;
                    }
                }
                res = self.internal.changed() => {
                    if res.is_err() || *self.internal.borrow() {
                        return;
                    }
                }
            }
        }
    }
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[inline]
fn is_cgnat(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    octets[0] == 100 && (64..=127).contains(&octets[1])
}

pub fn is_usable_lan_v4(v4: Ipv4Addr) -> bool {
    !v4.is_loopback()
        && !v4.is_unspecified()
        && !v4.is_link_local()
        && !v4.is_multicast()
        && !v4.is_broadcast()
        && (v4.is_private() || is_cgnat(v4))
}

pub fn is_usable_lan_ip(ip: &str) -> bool {
    match ip.trim().parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => is_usable_lan_v4(v4),
        Ok(IpAddr::V6(_)) | Err(_) => false,
    }
}

fn is_virtual_interface_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "vethernet",
        "wsl",
        "hyper-v",
        "virtualbox",
        "vbox",
        "vmware",
        "vmnet",
        "docker",
        "tailscale",
        "wireguard",
        "wg",
        "zerotier",
        "openvpn",
        "tap-",
        "tun",
        "hamachi",
        "radmin",
        "loopback",
        "npcap",
        "utun",
        "virbr",
        "br-",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn directed_broadcast(ip: Ipv4Addr, netmask: Ipv4Addr) -> Ipv4Addr {
    let ip_u32 = u32::from_be_bytes(ip.octets());
    let mask_u32 = u32::from_be_bytes(netmask.octets());
    if mask_u32 == 0 || mask_u32 == u32::MAX {
        return Ipv4Addr::BROADCAST;
    }
    Ipv4Addr::from((ip_u32 | !mask_u32).to_be_bytes())
}

fn primary_outbound_ipv4() -> Option<Ipv4Addr> {
    for target in ["8.8.8.8:80", "1.1.1.1:80"] {
        if let Ok(sock) = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) {
            if sock.connect(target).is_ok() {
                if let Ok(SocketAddr::V4(local)) = sock.local_addr() {
                    let ip = *local.ip();
                    if is_usable_lan_v4(ip) {
                        return Some(ip);
                    }
                }
            }
        }
    }
    None
}

fn collect_lan_interfaces() -> (Vec<LanInterface>, Vec<LanInterface>) {
    let mut preferred = Vec::new();
    let mut fallback = Vec::new();

    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if iface.is_loopback() {
                continue;
            }
            if let IfAddr::V4(v4_info) = iface.addr {
                if !is_usable_lan_v4(v4_info.ip) {
                    continue;
                }
                let broadcast = v4_info
                    .broadcast
                    .unwrap_or_else(|| directed_broadcast(v4_info.ip, v4_info.netmask));
                let is_virtual = is_virtual_interface_name(&iface.name);
                let entry = LanInterface {
                    name: iface.name,
                    ip: v4_info.ip,
                    netmask: v4_info.netmask,
                    broadcast,
                    is_virtual,
                };
                if is_virtual {
                    fallback.push(entry);
                } else {
                    preferred.push(entry);
                }
            }
        }
    }

    (preferred, fallback)
}

fn enumerate_lan_interfaces() -> Vec<LanInterface> {
    let (preferred, fallback) = collect_lan_interfaces();

    if !preferred.is_empty() {
        return preferred;
    }
    if !fallback.is_empty() {
        return fallback;
    }

    if let Some(v4) = primary_outbound_ipv4() {
        let [a, b, c, _] = v4.octets();
        return vec![LanInterface {
            name: "primary".to_string(),
            ip: v4,
            netmask: Ipv4Addr::new(255, 255, 255, 0),
            broadcast: Ipv4Addr::new(a, b, c, 255),
            is_virtual: false,
        }];
    }

    Vec::new()
}

pub fn list_usable_lan_interfaces() -> Vec<LanInterfaceInfo> {
    let ifaces = enumerate_lan_interfaces();
    let primary = primary_outbound_ipv4();
    let mut seen = HashSet::new();
    let mut result = Vec::new();

    for iface in ifaces {
        if seen.insert(iface.ip) {
            result.push((iface.ip, LanInterfaceInfo {
                name: iface.name,
                ip: iface.ip.to_string(),
                is_virtual: iface.is_virtual,
            }));
        }
    }

    if let Some(primary_ip) = primary {
        if let Some(pos) = result.iter().position(|(ip, _)| *ip == primary_ip) {
            let item = result.remove(pos);
            result.insert(0, item);
        }
    }

    result.into_iter().map(|(_, info)| info).collect()
}

fn is_ip_on_interfaces(peer_ip: IpAddr, ifaces: &[LanInterface], allow_loopback: bool) -> bool {
    if peer_ip.is_loopback() {
        return allow_loopback;
    }
    let IpAddr::V4(peer_v4) = peer_ip else {
        return false;
    };
    if !is_usable_lan_v4(peer_v4) {
        return false;
    }
    if peer_v4.is_private() {
        return true;
    }
    let peer_u32 = u32::from(peer_v4);
    ifaces.iter().any(|iface| {
        let mask_u32 = u32::from(iface.netmask);
        mask_u32 != 0 && (peer_u32 & mask_u32) == (u32::from(iface.ip) & mask_u32)
    })
}

pub fn is_ip_on_local_lan(peer_ip: IpAddr, allow_loopback: bool) -> bool {
    if peer_ip.is_loopback() {
        return allow_loopback;
    }
    let IpAddr::V4(peer_v4) = peer_ip else {
        return false;
    };
    if !is_usable_lan_v4(peer_v4) {
        return false;
    }
    if peer_v4.is_private() {
        return true;
    }
    let (preferred, fallback) = collect_lan_interfaces();
    let all_ifaces: Vec<LanInterface> = preferred.into_iter().chain(fallback).collect();
    is_ip_on_interfaces(peer_ip, &all_ifaces, allow_loopback)
}

fn resolve_local_ip(ifaces: &[LanInterface]) -> String {
    if let Some(primary) = primary_outbound_ipv4() {
        if ifaces.iter().any(|i| i.ip == primary) {
            return primary.to_string();
        }
    }
    if let Some(first) = ifaces.first() {
        return first.ip.to_string();
    }
    "127.0.0.1".to_string()
}

pub fn detect_local_ip() -> String {
    let ifaces = enumerate_lan_interfaces();
    resolve_local_ip(&ifaces)
}

pub fn detect_hostname() -> String {
    hostname::get()
        .ok()
        .map(|os| sanitize_display_name(&os.to_string_lossy(), "FastTransfer-PC", MAX_PEER_FIELD_LEN))
        .unwrap_or_else(|| "FastTransfer-PC".to_string())
}

fn broadcast_targets_from(ifaces: &[LanInterface]) -> Vec<SocketAddr> {
    let mut targets = vec![SocketAddr::from((Ipv4Addr::BROADCAST, UDP_BROADCAST_PORT))];
    for iface in ifaces {
        let addr = SocketAddr::from((iface.broadcast, UDP_BROADCAST_PORT));
        if !targets.contains(&addr) {
            targets.push(addr);
        }
    }
    targets
}

fn collect_interface_snapshot() -> InterfaceSnapshot {
    let ifaces = enumerate_lan_interfaces();
    let local_ip = resolve_local_ip(&ifaces);
    let targets = broadcast_targets_from(&ifaces);
    InterfaceSnapshot {
        local_ip,
        ifaces,
        targets,
    }
}

fn parse_capabilities(raw: &str) -> Vec<String> {
    let mut caps = Vec::new();
    for item in raw.split(',') {
        let trimmed = item.trim();
        if !trimmed.is_empty() && !caps.iter().any(|c| c == trimmed) {
            caps.push(trimmed.to_string());
        }
    }
    caps
}

fn canonical_beacon_message(
    id: &str,
    name: &str,
    ip: &str,
    port: u16,
    protocol_version: u16,
    caps: &str,
) -> String {
    format!("{BEACON_MAGIC}\n{id}\n{name}\n{ip}\n{port}\n{protocol_version}\n{caps}")
}

#[allow(clippy::too_many_arguments)]
fn verify_beacon_signature(
    id: &str,
    name: &str,
    ip: &str,
    port: u16,
    protocol_version: u16,
    caps: &str,
    pubkey_hex: &str,
    sig_hex: &str,
) -> bool {
    let Ok(pk) = hex_to_bytes::<32>(pubkey_hex) else {
        return false;
    };
    if device_id_from_pubkey(&pk) != id {
        return false;
    }
    let Ok(sig) = hex_to_bytes::<64>(sig_hex) else {
        return false;
    };
    let msg = canonical_beacon_message(id, name, ip, port, protocol_version, caps);
    verify_ed25519_signature(&pk, msg.as_bytes(), &sig)
}

fn build_signed_beacon_payload(
    identity: &DeviceIdentity,
    name: &str,
    ip: &str,
    port: u16,
) -> Result<Vec<u8>, String> {
    let msg = canonical_beacon_message(
        &identity.device_id,
        name,
        ip,
        port,
        PROTOCOL_VERSION,
        BEACON_CAPS,
    );
    let sig_hex = bytes_to_hex(&identity.sign(msg.as_bytes()));
    let beacon = UdpBeacon {
        magic: BEACON_MAGIC.to_string(),
        id: identity.device_id.clone(),
        name: name.to_string(),
        ip: ip.to_string(),
        port,
        protocol_version: PROTOCOL_VERSION,
        capabilities: parse_capabilities(BEACON_CAPS),
        pubkey_hex: identity.pubkey_hex.clone(),
        sig_hex,
    };
    serde_json::to_vec(&beacon)
        .map_err(|e| format!("failed to serialize UDP discovery beacon: {e}"))
}

fn parse_and_verify_udp_beacon(
    bytes: &[u8],
    src_addr: SocketAddr,
    local_id: &str,
    now_unix: u64,
) -> Option<PeerInfo> {
    let beacon = serde_json::from_slice::<UdpBeacon>(bytes).ok()?;
    if beacon.magic != BEACON_MAGIC || beacon.protocol_version < 3 {
        return None;
    }

    let src_ip = src_addr.ip().to_string();
    if !is_usable_lan_ip(&src_ip) {
        return None;
    }
    if beacon.ip.trim() != src_ip {
        return None;
    }

    let peer_id = sanitize_display_name(&beacon.id, "", MAX_PEER_FIELD_LEN);
    if peer_id.is_empty() || peer_id == local_id || beacon.port == 0 {
        return None;
    }
    let peer_name = sanitize_display_name(&beacon.name, "FastTransfer Peer", MAX_PEER_FIELD_LEN);

    let caps = beacon.capabilities.join(",");
    if !verify_beacon_signature(
        &peer_id,
        &peer_name,
        &src_ip,
        beacon.port,
        beacon.protocol_version,
        &caps,
        &beacon.pubkey_hex,
        &beacon.sig_hex,
    ) {
        return None;
    }

    Some(PeerInfo {
        id: peer_id,
        name: peer_name,
        ip: src_ip,
        port: beacon.port,
        pubkey_hex: beacon.pubkey_hex,
        protocol_version: beacon.protocol_version,
        capabilities: parse_capabilities(&caps),
        last_seen_unix: now_unix,
    })
}

pub async fn get_sorted_peers(peers: &Arc<RwLock<HashMap<String, PeerEntry>>>) -> Vec<PeerInfo> {
    let guard = peers.read().await;
    sort_peers(&guard)
}

#[allow(clippy::too_many_arguments)]
pub fn start_discovery(
    identity: DeviceIdentity,
    local_info: Arc<RwLock<LocalDeviceInfo>>,
    peers: Arc<RwLock<HashMap<String, PeerEntry>>>,
    shutdown_rx: watch::Receiver<bool>,
    on_peers_changed: Arc<dyn Fn(Vec<PeerInfo>) + Send + Sync>,
    on_local_info_changed: Arc<dyn Fn(LocalDeviceInfo) + Send + Sync>,
    on_status_changed: Arc<dyn Fn(DiscoveryStatusEvent) + Send + Sync>,
) -> Result<DiscoveryHandle, String> {
    let initial_local = local_info
        .try_read()
        .map(|g| g.clone())
        .map_err(|_| "local_info lock unavailable during startup".to_string())?;

    let initial_snapshot = collect_interface_snapshot();
    let (iface_tx, iface_rx) = watch::channel(initial_snapshot);
    let (internal_shutdown_tx, internal_shutdown_rx) = watch::channel(false);
    let shutdown = ShutdownSignal {
        external: shutdown_rx,
        internal: internal_shutdown_rx,
    };

    let recv_sock_res = create_udp_recv_socket_with_retry();
    let (recv_sock, udp_listening, udp_degraded, status_msg) = match recv_sock_res {
        Ok(sock) => (Some(sock), true, false, None),
        Err(e) => {
            eprintln!("[discovery] UDP port {UDP_BROADCAST_PORT} unavailable: {e}");
            (
                None,
                false,
                true,
                Some(format!(
                    "UDP port {UDP_BROADCAST_PORT} sedang dipakai proses lain; mode terima beacon via mDNS."
                )),
            )
        }
    };

    let fullname_to_id: Arc<RwLock<HashMap<String, String>>> =
        Arc::new(RwLock::new(HashMap::new()));
    let mut tasks = Vec::new();

    let mdns_task = start_mdns(
        identity.clone(),
        initial_local.clone(),
        Arc::clone(&local_info),
        Arc::clone(&peers),
        Arc::clone(&fullname_to_id),
        iface_rx.clone(),
        shutdown.clone(),
        Arc::clone(&on_peers_changed),
        Arc::clone(&on_status_changed),
        udp_listening,
        udp_degraded,
        status_msg,
    );
    tasks.push(mdns_task);

    // Per-NIC UDP broadcaster (`AUD-026`, `AUD-004`) using per-interface signed beacon payloads.
    let mut bcast_iface_rx = iface_rx.clone();
    let mut bcast_shutdown = shutdown.clone();
    let local_for_bcast = Arc::clone(&local_info);
    let identity_for_bcast = identity.clone();
    tasks.push(spawn_task(async move {
        let fallback_send = create_udp_send_socket(Ipv4Addr::UNSPECIFIED)
            .ok()
            .and_then(|s| UdpSocket::from_std(s).ok());
        let mut nic_sockets: HashMap<Ipv4Addr, UdpSocket> = HashMap::new();
        let mut payload_cache: HashMap<(String, u16, Ipv4Addr), Vec<u8>> = HashMap::new();
        let mut ticker = time::interval(Duration::from_secs(BROADCAST_INTERVAL_SECS));
        ticker.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        let mut last_error: Option<String> = None;

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let snapshot = bcast_iface_rx.borrow_and_update().clone();
                    let (local_name, local_port) = {
                        let guard = local_for_bcast.read().await;
                        (guard.name.clone(), guard.port)
                    };
                    payload_cache.retain(|(name, port, _), _| name == &local_name && *port == local_port);

                    let mut sent_any = false;
                    nic_sockets.retain(|ip, _| snapshot.ifaces.iter().any(|i| i.ip == *ip));

                    for iface in &snapshot.ifaces {
                        if let std::collections::hash_map::Entry::Vacant(e) =
                            nic_sockets.entry(iface.ip)
                        {
                            if let Ok(std_s) = create_udp_send_socket(iface.ip) {
                                if let Ok(ts) = UdpSocket::from_std(std_s) {
                                    e.insert(ts);
                                }
                            }
                        }

                        let cache_key = (local_name.clone(), local_port, iface.ip);
                        let payload_bytes = match payload_cache.get(&cache_key) {
                            Some(cached) => cached.clone(),
                            None => {
                                let ip_str = iface.ip.to_string();
                                match build_signed_beacon_payload(
                                    &identity_for_bcast,
                                    &local_name,
                                    &ip_str,
                                    local_port,
                                ) {
                                    Ok(bytes) => {
                                        payload_cache.insert(cache_key, bytes.clone());
                                        bytes
                                    }
                                    Err(_) => continue,
                                }
                            }
                        };

                        if let Some(sock) = nic_sockets.get(&iface.ip) {
                            let subnet_target = SocketAddr::from((iface.broadcast, UDP_BROADCAST_PORT));
                            if sock.send_to(&payload_bytes, subnet_target).await.is_ok() {
                                sent_any = true;
                            }
                            let global_target = SocketAddr::from((Ipv4Addr::BROADCAST, UDP_BROADCAST_PORT));
                            if subnet_target != global_target {
                                let _ = sock.send_to(&payload_bytes, global_target).await;
                            }
                        }
                    }

                    if !sent_any {
                        if let Some(ref sock) = fallback_send {
                            if let Ok(fallback_v4) = snapshot.local_ip.parse::<Ipv4Addr>() {
                                if is_usable_lan_v4(fallback_v4) {
                                    let cache_key = (local_name.clone(), local_port, fallback_v4);
                                    let payload_bytes = match payload_cache.get(&cache_key) {
                                        Some(cached) => cached.clone(),
                                        None => match build_signed_beacon_payload(
                                            &identity_for_bcast,
                                            &local_name,
                                            &snapshot.local_ip,
                                            local_port,
                                        ) {
                                            Ok(bytes) => {
                                                payload_cache.insert(cache_key, bytes.clone());
                                                bytes
                                            }
                                            Err(_) => Vec::new(),
                                        },
                                    };
                                    if !payload_bytes.is_empty() {
                                        for target in &snapshot.targets {
                                            match sock.send_to(&payload_bytes, *target).await {
                                                Ok(_) => last_error = None,
                                                Err(e) => {
                                                    let msg = format!("{target}: {e}");
                                                    if last_error.as_deref() != Some(msg.as_str()) {
                                                        eprintln!("[discovery] UDP broadcast send failed ({msg})");
                                                        last_error = Some(msg);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                _ = bcast_shutdown.wait_for_shutdown() => {
                    break;
                }
            }
        }
    }));

    if let Some(std_recv) = recv_sock {
        let peers_for_udp = Arc::clone(&peers);
        let cb_for_udp = Arc::clone(&on_peers_changed);
        let local_id_for_recv = initial_local.id.clone();
        let mut recv_shutdown = shutdown.clone();
        tasks.push(spawn_task(async move {
            let Ok(tokio_recv) = UdpSocket::from_std(std_recv) else {
                eprintln!("[discovery] Failed to adopt UDP recv socket");
                return;
            };
            let mut buf = vec![0u8; 4096];

            loop {
                tokio::select! {
                    res = tokio_recv.recv_from(&mut buf) => {
                        match res {
                            Ok((len, src_addr)) => {
                                if let Some(peer) = parse_and_verify_udp_beacon(
                                    &buf[..len],
                                    src_addr,
                                    &local_id_for_recv,
                                    now_unix_secs(),
                                ) {
                                    upsert_peer(&peers_for_udp, peer, PeerSource::Udp, &cb_for_udp).await;
                                }
                            }
                            Err(e) => {
                                if e.raw_os_error() != Some(10054) {
                                    eprintln!("[discovery] UDP recv_from error: {e}");
                                }
                                time::sleep(Duration::from_millis(100)).await;
                            }
                        }
                    }
                    _ = recv_shutdown.wait_for_shutdown() => {
                        break;
                    }
                }
            }
        }));
    }

    // Single unified 4s interface monitor: computes (local_ip, ifaces, targets) once and notifies subscribers.
    let mut iface_shutdown = shutdown.clone();
    let local_for_mon = Arc::clone(&local_info);
    tasks.push(spawn_task(async move {
        let mut ticker = time::interval(Duration::from_secs(INTERFACE_POLL_INTERVAL_SECS));
        ticker.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        let mut last_snapshot = iface_rx.borrow().clone();

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let next_snapshot = collect_interface_snapshot();
                    let snapshot_changed = next_snapshot != last_snapshot;
                    let maybe_updated_local = {
                        let mut guard = local_for_mon.write().await;
                        if guard.ip != next_snapshot.local_ip {
                            guard.ip = next_snapshot.local_ip.clone();
                            Some(guard.clone())
                        } else {
                            None
                        }
                    };
                    if let Some(updated) = maybe_updated_local {
                        on_local_info_changed(updated);
                    }
                    if snapshot_changed {
                        last_snapshot = next_snapshot.clone();
                        let _ = iface_tx.send(next_snapshot);
                    }
                }
                _ = iface_shutdown.wait_for_shutdown() => {
                    break;
                }
            }
        }
    }));

    // Reaper: expires peers when !mdns_active AND UDP TTL elapsed, and probes stale mDNS peers (> 45s).
    let mut reaper_shutdown = shutdown;
    tasks.push(spawn_task(async move {
        let mut ticker = time::interval(Duration::from_secs(REAPER_INTERVAL_SECS));
        ticker.set_missed_tick_behavior(time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    reap_peers_once_at(
                        &peers,
                        &fullname_to_id,
                        &on_peers_changed,
                        now_unix_secs(),
                    )
                    .await;
                }
                _ = reaper_shutdown.wait_for_shutdown() => {
                    break;
                }
            }
        }
    }));

    Ok(DiscoveryHandle {
        internal_shutdown_tx,
        tasks,
    })
}

async fn probe_tcp_reachable(ip: &str, port: u16) -> bool {
    let Ok(parsed_ip) = ip.trim().parse::<IpAddr>() else {
        return false;
    };
    let addr = SocketAddr::new(parsed_ip, port);
    matches!(
        time::timeout(
            Duration::from_millis(MDNS_PROBE_TIMEOUT_MS),
            TcpStream::connect(addr),
        )
        .await,
        Ok(Ok(_))
    )
}

async fn reap_peers_once_at(
    peers: &Arc<RwLock<HashMap<String, PeerEntry>>>,
    fullname_to_id: &Arc<RwLock<HashMap<String, String>>>,
    on_peers_changed: &Arc<dyn Fn(Vec<PeerInfo>) + Send + Sync>,
    now: u64,
) {
    let mut probe_candidates: Vec<(String, String, u16)> = Vec::new();
    let mut removed_ids: Vec<String> = Vec::new();

    let mut updated = {
        let mut guard = peers.write().await;
        let before = guard.len();

        guard.retain(|id, entry| {
            let udp_fresh = entry
                .last_udp_seen_unix
                .is_some_and(|seen| now.saturating_sub(seen) <= PEER_TTL_SECS);
            if entry.mdns_active {
                if !udp_fresh {
                    let mdns_stale = entry
                        .last_mdns_seen_unix
                        .is_none_or(|seen| now.saturating_sub(seen) > MDNS_STALE_CHECK_SECS);
                    if mdns_stale {
                        probe_candidates.push((
                            id.clone(),
                            entry.info.ip.clone(),
                            entry.info.port,
                        ));
                    }
                }
                return true;
            }
            if udp_fresh {
                true
            } else {
                removed_ids.push(id.clone());
                false
            }
        });

        if guard.len() != before {
            Some(sort_peers(&guard))
        } else {
            None
        }
    };

    if !probe_candidates.is_empty() {
        let mut probe_handles = Vec::with_capacity(probe_candidates.len());
        for (peer_id, ip, port) in probe_candidates {
            probe_handles.push(tokio::spawn(async move {
                let reachable = probe_tcp_reachable(&ip, port).await;
                (peer_id, reachable)
            }));
        }

        let mut probe_results = Vec::with_capacity(probe_handles.len());
        for handle in probe_handles {
            if let Ok(res) = handle.await {
                probe_results.push(res);
            }
        }

        let check_now = now.max(now_unix_secs());
        let mut guard = peers.write().await;
        let mut probe_changed = false;

        for (peer_id, reachable) in probe_results {
            let Some(entry) = guard.get_mut(&peer_id) else {
                continue;
            };
            let udp_fresh = entry
                .last_udp_seen_unix
                .is_some_and(|seen| check_now.saturating_sub(seen) <= PEER_TTL_SECS);
            if udp_fresh || !entry.mdns_active {
                continue;
            }
            let still_stale = entry
                .last_mdns_seen_unix
                .is_none_or(|seen| check_now.saturating_sub(seen) > MDNS_STALE_CHECK_SECS);
            if !still_stale {
                continue;
            }

            if reachable {
                entry.last_mdns_seen_unix = Some(check_now);
                entry.info.last_seen_unix = check_now;
            } else {
                entry.mdns_active = false;
                guard.remove(&peer_id);
                removed_ids.push(peer_id);
                probe_changed = true;
            }
        }

        if probe_changed {
            updated = Some(sort_peers(&guard));
        }
    }

    if !removed_ids.is_empty() {
        let active_ids: HashSet<String> = {
            let guard = peers.read().await;
            guard.keys().cloned().collect()
        };
        let mut map = fullname_to_id.write().await;
        map.retain(|_, pid| !removed_ids.contains(pid) && active_ids.contains(pid));
    }

    if let Some(sorted) = updated {
        on_peers_changed(sorted);
    }
}

fn spawn_task<F>(future: F) -> tauri::async_runtime::JoinHandle<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        tauri::async_runtime::JoinHandle::Tokio(handle.spawn(future))
    } else {
        tauri::async_runtime::spawn(future)
    }
}

fn register_mdns_service(
    mdns: &ServiceDaemon,
    identity: &DeviceIdentity,
    local: &LocalDeviceInfo,
    ifaces: &[LanInterface],
) {
    let mut ip_addrs: Vec<IpAddr> = ifaces.iter().map(|i| IpAddr::V4(i.ip)).collect();
    if let Ok(v4) = local.ip.trim().parse::<Ipv4Addr>() {
        if is_usable_lan_v4(v4) && !ip_addrs.contains(&IpAddr::V4(v4)) {
            ip_addrs.push(IpAddr::V4(v4));
        }
    }
    if ip_addrs.is_empty() || !is_usable_lan_ip(&local.ip) {
        return;
    }

    let instance_name = format!("ft-{}", sanitize_dns_label(&local.id, "node"));
    let host_label = sanitize_dns_label(&local.name, "fasttransfer");
    let host_name = format!("{host_label}.local.");
    let port_str = local.port.to_string();
    let ver_str = PROTOCOL_VERSION.to_string();
    let msg = canonical_beacon_message(
        &identity.device_id,
        &local.name,
        &local.ip,
        local.port,
        PROTOCOL_VERSION,
        BEACON_CAPS,
    );
    let sig_hex = bytes_to_hex(&identity.sign(msg.as_bytes()));

    let properties = [
        ("id", local.id.as_str()),
        ("name", local.name.as_str()),
        ("ip", local.ip.as_str()),
        ("port", port_str.as_str()),
        ("ver", ver_str.as_str()),
        ("caps", BEACON_CAPS),
        ("pk", identity.pubkey_hex.as_str()),
        ("sig", sig_hex.as_str()),
    ];

    let service_info_res = ServiceInfo::new(
        SERVICE_TYPE,
        &instance_name,
        &host_name,
        &ip_addrs[..],
        local.port,
        &properties[..],
    );

    match service_info_res {
        Ok(service_info) => {
            if let Err(e) = mdns.register(service_info) {
                eprintln!("[discovery] mDNS service registration failed: {e}");
            }
        }
        Err(e) => {
            eprintln!("[discovery] mDNS ServiceInfo construction failed: {e}");
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn start_mdns(
    identity: DeviceIdentity,
    local: LocalDeviceInfo,
    local_info: Arc<RwLock<LocalDeviceInfo>>,
    peers: Arc<RwLock<HashMap<String, PeerEntry>>>,
    fullname_to_id: Arc<RwLock<HashMap<String, String>>>,
    mut iface_rx: watch::Receiver<InterfaceSnapshot>,
    mut shutdown: ShutdownSignal,
    on_peers_changed: Arc<dyn Fn(Vec<PeerInfo>) + Send + Sync>,
    on_status_changed: Arc<dyn Fn(DiscoveryStatusEvent) + Send + Sync>,
    udp_listening: bool,
    udp_degraded: bool,
    status_msg: Option<String>,
) -> tauri::async_runtime::JoinHandle<()> {
    spawn_task(async move {
        let initial_snapshot = iface_rx.borrow_and_update().clone();
        let identity_init = identity.clone();
        let local_init = local.clone();
        let ifaces_init = initial_snapshot.ifaces.clone();

        let init_res = tokio::task::spawn_blocking(move || {
            let mdns = match ServiceDaemon::new() {
                Ok(daemon) => daemon,
                Err(e) => {
                    eprintln!(
                        "[discovery] mDNS daemon init failed (continuing with UDP fallback): {e}"
                    );
                    return None;
                }
            };
            register_mdns_service(&mdns, &identity_init, &local_init, &ifaces_init);
            match mdns.browse(SERVICE_TYPE) {
                Ok(rx) => Some((mdns, rx)),
                Err(e) => {
                    eprintln!(
                        "[discovery] mDNS browse failed (continuing with UDP fallback): {e}"
                    );
                    if let Ok(rx) = mdns.shutdown() {
                        let _ = rx.recv_timeout(std::time::Duration::from_millis(500));
                    }
                    None
                }
            }
        })
        .await
        .ok()
        .flatten();

        let Some((mdns, receiver)) = init_res else {
            on_status_changed(DiscoveryStatusEvent {
                mdns_active: false,
                udp_listening,
                udp_degraded,
                message: status_msg,
            });
            return;
        };

        on_status_changed(DiscoveryStatusEvent {
            mdns_active: true,
            udp_listening,
            udp_degraded,
            message: status_msg,
        });

        let mut last_registered_ip = local.ip.clone();
        let mut last_registered_ifaces = initial_snapshot.ifaces;

        loop {
            tokio::select! {
                res = iface_rx.changed() => {
                    if res.is_err() {
                        break;
                    }
                    let snapshot = iface_rx.borrow_and_update().clone();
                    let cur_local = local_info.read().await.clone();
                    if cur_local.ip != last_registered_ip || snapshot.ifaces != last_registered_ifaces {
                        last_registered_ip = cur_local.ip.clone();
                        last_registered_ifaces = snapshot.ifaces.clone();
                        let mdns_c = mdns.clone();
                        let id_c = identity.clone();
                        let ifaces_c = snapshot.ifaces;
                        let _ = tokio::task::spawn_blocking(move || {
                            register_mdns_service(&mdns_c, &id_c, &cur_local, &ifaces_c);
                        })
                        .await;
                    }
                }
                _ = shutdown.wait_for_shutdown() => {
                    break;
                }
                ev = receiver.recv_async() => {
                    let Ok(event) = ev else {
                        break;
                    };
                    match event {
                        ServiceEvent::ServiceResolved(info) => {
                            let fullname = info.get_fullname().to_string();
                            let Some(ver) = info
                                .get_property_val_str("ver")
                                .and_then(|v| v.trim().parse::<u16>().ok())
                                .filter(|&v| v >= 3)
                            else {
                                continue;
                            };

                            let Some(id) = info
                                .get_property_val_str("id")
                                .map(|s| sanitize_display_name(s, "", MAX_PEER_FIELD_LEN))
                                .filter(|s| !s.is_empty())
                            else {
                                continue;
                            };
                            if id == local.id {
                                continue;
                            }

                            let expected_prefix = format!("ft-{}.", sanitize_dns_label(&id, "node"));
                            if !fullname.starts_with(&expected_prefix) {
                                continue;
                            }

                            let name = info
                                .get_property_val_str("name")
                                .map(|s| sanitize_display_name(s, "FastTransfer Peer", MAX_PEER_FIELD_LEN))
                                .unwrap_or_else(|| "FastTransfer Peer".to_string());

                            let port = info
                                .get_property_val_str("port")
                                .and_then(|p| p.trim().parse::<u16>().ok())
                                .filter(|&p| p > 0)
                                .unwrap_or_else(|| info.get_port());
                            if port == 0 {
                                continue;
                            }

                            let Some(txt_ip) = info
                                .get_property_val_str("ip")
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            else {
                                continue;
                            };
                            if !is_usable_lan_ip(txt_ip) {
                                continue;
                            }
                            let Ok(txt_v4) = txt_ip.parse::<Ipv4Addr>() else {
                                continue;
                            };
                            let has_matching_v4 = info.get_addresses().iter().any(|addr| match addr {
                                IpAddr::V4(v4) => *v4 == txt_v4,
                                IpAddr::V6(_) => false,
                            });
                            if !has_matching_v4 {
                                continue;
                            }

                            let pk_hex = info.get_property_val_str("pk").map(str::trim).unwrap_or("");
                            let sig_hex = info.get_property_val_str("sig").map(str::trim).unwrap_or("");
                            let caps = info.get_property_val_str("caps").unwrap_or("");

                            if !verify_beacon_signature(&id, &name, txt_ip, port, ver, caps, pk_hex, sig_hex) {
                                continue;
                            }

                            {
                                let mut map = fullname_to_id.write().await;
                                if map.len() >= MAX_ACTIVE_PEERS && !map.contains_key(&fullname) {
                                    continue;
                                }
                                map.insert(fullname, id.clone());
                            }

                            let peer = PeerInfo {
                                id,
                                name,
                                ip: txt_ip.to_string(),
                                port,
                                pubkey_hex: pk_hex.to_string(),
                                protocol_version: ver,
                                capabilities: parse_capabilities(caps),
                                last_seen_unix: now_unix_secs(),
                            };
                            upsert_peer(&peers, peer, PeerSource::Mdns, &on_peers_changed).await;
                        }
                        ServiceEvent::ServiceRemoved(_service_type, fullname) => {
                            let removed_id = {
                                let mut map = fullname_to_id.write().await;
                                map.remove(&fullname)
                            };
                            if let Some(peer_id) = removed_id {
                                mark_mdns_removed(&peers, &peer_id, &on_peers_changed).await;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(rx) = mdns.shutdown() {
                let _ = rx.recv_timeout(std::time::Duration::from_secs(1));
            }
        })
        .await;
    })
}

fn create_udp_send_socket(bind_ip: Ipv4Addr) -> Result<std::net::UdpSocket, String> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| format!("failed to create UDP send socket: {e}"))?;
    socket
        .set_broadcast(true)
        .map_err(|e| format!("failed to enable SO_BROADCAST on UDP send socket: {e}"))?;
    socket
        .set_nonblocking(true)
        .map_err(|e| format!("failed to set UDP send socket nonblocking: {e}"))?;
    let bind_addr = SocketAddrV4::new(bind_ip, 0);
    socket
        .bind(&SockAddr::from(bind_addr))
        .map_err(|e| format!("failed to bind UDP send socket on {bind_ip}: {e}"))?;
    Ok(std::net::UdpSocket::from(socket))
}

#[cfg(windows)]
pub(crate) fn set_windows_exclusive_addr(socket: &Socket) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{setsockopt, SOL_SOCKET, SO_EXCLUSIVEADDRUSE};
    let val: i32 = 1;
    // SAFETY: valid socket handle with pointer to stack-allocated i32 option value.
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

#[cfg(not(windows))]
pub(crate) fn set_windows_exclusive_addr(_socket: &Socket) -> std::io::Result<()> {
    Ok(())
}

fn create_udp_recv_socket_with_retry() -> Result<std::net::UdpSocket, String> {
    let mut last_err = String::new();
    for attempt in 0..3 {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
            .map_err(|e| format!("failed to create UDP recv socket: {e}"))?;

        #[cfg(unix)]
        let _ = socket.set_reuse_address(true);
        #[cfg(windows)]
        let _ = set_windows_exclusive_addr(&socket);

        let _ = socket.set_broadcast(true);
        socket
            .set_nonblocking(true)
            .map_err(|e| format!("failed to set UDP recv socket nonblocking: {e}"))?;

        let primary_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, UDP_BROADCAST_PORT);
        match socket.bind(&SockAddr::from(primary_addr)) {
            Ok(()) => return Ok(std::net::UdpSocket::from(socket)),
            Err(e) => {
                last_err = e.to_string();
                if attempt < 2 {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
            }
        }
    }
    Err(last_err)
}

async fn upsert_peer(
    peers: &Arc<RwLock<HashMap<String, PeerEntry>>>,
    mut peer: PeerInfo,
    source: PeerSource,
    on_peers_changed: &Arc<dyn Fn(Vec<PeerInfo>) + Send + Sync>,
) {
    if peer.protocol_version < 3 {
        return;
    }

    let updated = {
        let mut guard = peers.write().await;
        if !guard.contains_key(&peer.id) && guard.len() >= MAX_ACTIVE_PEERS {
            return;
        }
        let now = peer.last_seen_unix;
        let existing = guard.get(&peer.id);

        if source == PeerSource::Mdns {
            if let Some(ex) = existing {
                let udp_fresh = ex
                    .last_udp_seen_unix
                    .is_some_and(|t| now.saturating_sub(t) <= PEER_TTL_SECS);
                if udp_fresh && is_usable_lan_ip(&ex.info.ip) {
                    peer.ip = ex.info.ip.clone();
                }
            }
        }

        let changed = match existing {
            Some(ex) => {
                ex.info.name != peer.name
                    || ex.info.ip != peer.ip
                    || ex.info.port != peer.port
                    || ex.info.pubkey_hex != peer.pubkey_hex
                    || ex.info.protocol_version != peer.protocol_version
                    || ex.info.capabilities != peer.capabilities
            }
            None => true,
        };

        let (mdns_active, last_udp_seen_unix, last_mdns_seen_unix) = match source {
            PeerSource::Udp => (
                existing.is_some_and(|e| e.mdns_active),
                Some(now),
                existing.and_then(|e| e.last_mdns_seen_unix),
            ),
            PeerSource::Mdns => (
                true,
                existing.and_then(|e| e.last_udp_seen_unix),
                Some(now),
            ),
        };

        let capabilities = peer.capabilities.clone();
        guard.insert(
            peer.id.clone(),
            PeerEntry {
                info: peer,
                capabilities,
                mdns_active,
                last_udp_seen_unix,
                last_mdns_seen_unix,
            },
        );
        if changed {
            Some(sort_peers(&guard))
        } else {
            None
        }
    };

    if let Some(sorted) = updated {
        on_peers_changed(sorted);
    }
}

async fn mark_mdns_removed(
    peers: &Arc<RwLock<HashMap<String, PeerEntry>>>,
    peer_id: &str,
    on_peers_changed: &Arc<dyn Fn(Vec<PeerInfo>) + Send + Sync>,
) {
    mark_mdns_removed_at(peers, peer_id, on_peers_changed, now_unix_secs()).await;
}

async fn mark_mdns_removed_at(
    peers: &Arc<RwLock<HashMap<String, PeerEntry>>>,
    peer_id: &str,
    on_peers_changed: &Arc<dyn Fn(Vec<PeerInfo>) + Send + Sync>,
    now: u64,
) {
    let updated = {
        let mut guard = peers.write().await;
        if let Some(entry) = guard.get_mut(peer_id) {
            entry.mdns_active = false;
            let udp_fresh = entry
                .last_udp_seen_unix
                .is_some_and(|t| now.saturating_sub(t) <= PEER_TTL_SECS);
            if !udp_fresh {
                guard.remove(peer_id);
                Some(sort_peers(&guard))
            } else {
                None
            }
        } else {
            None
        }
    };

    if let Some(sorted) = updated {
        on_peers_changed(sorted);
    }
}

fn sort_peers(map: &HashMap<String, PeerEntry>) -> Vec<PeerInfo> {
    let mut list: Vec<PeerInfo> = map.values().map(|e| e.info.clone()).collect();
    list.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.ip.cmp(&b.ip))
            .then_with(|| a.id.cmp(&b.id))
    });
    list
}

fn sanitize_dns_label(raw: &str, fallback: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;

    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 48 {
            break;
        }
    }

    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    fn test_identity() -> (DeviceIdentity, std::path::PathBuf) {
        let dir = std::env::temp_dir()
            .join("FastTransferTests")
            .join(format!("disc-{}", uuid::Uuid::new_v4()));
        let id = DeviceIdentity::load_or_create_in(dir.clone()).expect("identity");
        (id, dir)
    }

    #[test]
    fn test_is_usable_lan_v4() {
        assert!(is_usable_lan_v4(Ipv4Addr::new(192, 168, 1, 10)));
        assert!(is_usable_lan_v4(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(is_usable_lan_v4(Ipv4Addr::new(172, 16, 0, 1)));
        assert!(is_usable_lan_v4(Ipv4Addr::new(172, 31, 255, 254)));
        assert!(is_usable_lan_v4(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(is_usable_lan_v4(Ipv4Addr::new(100, 127, 255, 254)));

        assert!(!is_usable_lan_v4(Ipv4Addr::LOCALHOST));
        assert!(!is_usable_lan_v4(Ipv4Addr::UNSPECIFIED));
        assert!(!is_usable_lan_v4(Ipv4Addr::new(169, 254, 1, 1)));
        assert!(!is_usable_lan_v4(Ipv4Addr::new(224, 0, 0, 1)));
        assert!(!is_usable_lan_v4(Ipv4Addr::BROADCAST));
        assert!(!is_usable_lan_v4(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!is_usable_lan_v4(Ipv4Addr::new(172, 32, 0, 1)));
        assert!(!is_usable_lan_v4(Ipv4Addr::new(100, 63, 255, 254)));
        assert!(!is_usable_lan_v4(Ipv4Addr::new(100, 128, 0, 1)));
    }

    #[test]
    fn test_directed_broadcast() {
        assert_eq!(
            directed_broadcast(Ipv4Addr::new(192, 168, 1, 42), Ipv4Addr::new(255, 255, 255, 0)),
            Ipv4Addr::new(192, 168, 1, 255)
        );
        assert_eq!(
            directed_broadcast(Ipv4Addr::new(10, 10, 20, 5), Ipv4Addr::new(255, 255, 0, 0)),
            Ipv4Addr::new(10, 10, 255, 255)
        );
        assert_eq!(
            directed_broadcast(Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::UNSPECIFIED),
            Ipv4Addr::BROADCAST
        );
        assert_eq!(
            directed_broadcast(Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::BROADCAST),
            Ipv4Addr::BROADCAST
        );
    }

    #[test]
    fn test_is_virtual_interface_name() {
        assert!(is_virtual_interface_name("vEthernet (WSL)"));
        assert!(is_virtual_interface_name("Tailscale"));
        assert!(is_virtual_interface_name("VMware Network Adapter VMnet8"));
        assert!(is_virtual_interface_name("docker0"));
        assert!(is_virtual_interface_name("WireGuard Tunnel"));

        assert!(!is_virtual_interface_name("Wi-Fi"));
        assert!(!is_virtual_interface_name("Ethernet"));
        assert!(!is_virtual_interface_name("en0"));
    }

    #[test]
    fn test_signed_beacon_roundtrip_and_tamper_rejection() {
        let (identity, dir) = test_identity();
        let payload = build_signed_beacon_payload(&identity, "Laptop-A", "192.168.1.50", 45889)
            .expect("beacon payload");

        let src_ok = SocketAddr::from((Ipv4Addr::new(192, 168, 1, 50), 45888));
        let parsed = parse_and_verify_udp_beacon(&payload, src_ok, "other-device", 1234)
            .expect("valid v3 beacon");
        assert_eq!(parsed.id, identity.device_id);
        assert_eq!(parsed.name, "Laptop-A");
        assert_eq!(parsed.ip, "192.168.1.50");
        assert_eq!(parsed.port, 45889);
        assert_eq!(parsed.protocol_version, PROTOCOL_VERSION);
        assert_eq!(
            parsed.capabilities,
            vec![
                "tls13".to_string(),
                "block-root-v3".to_string(),
                "text-v1".to_string(),
            ]
        );
        assert!(parsed.capabilities.iter().any(|c| c == "text-v1"));

        // Older v3 peer without text-v1 capability remains compatible.
        let older_caps = "tls13,block-root-v3";
        let older_msg = canonical_beacon_message(
            &identity.device_id,
            "Laptop-Old",
            "192.168.1.50",
            45889,
            PROTOCOL_VERSION,
            older_caps,
        );
        let older_beacon = UdpBeacon {
            magic: BEACON_MAGIC.to_string(),
            id: identity.device_id.clone(),
            name: "Laptop-Old".to_string(),
            ip: "192.168.1.50".to_string(),
            port: 45889,
            protocol_version: PROTOCOL_VERSION,
            capabilities: parse_capabilities(older_caps),
            pubkey_hex: identity.pubkey_hex.clone(),
            sig_hex: bytes_to_hex(&identity.sign(older_msg.as_bytes())),
        };
        let older_bytes = serde_json::to_vec(&older_beacon).unwrap();
        let older_parsed =
            parse_and_verify_udp_beacon(&older_bytes, src_ok, "other-device", 1234)
                .expect("older v3 beacon without text-v1 must remain compatible");
        assert_eq!(older_parsed.capabilities, vec!["tls13", "block-root-v3"]);

        // Source IP mismatch must be rejected even with a valid signature.
        let src_mismatch = SocketAddr::from((Ipv4Addr::new(192, 168, 1, 99), 45888));
        assert!(parse_and_verify_udp_beacon(&payload, src_mismatch, "other-device", 1234).is_none());

        // Self-beacon must be ignored.
        assert!(
            parse_and_verify_udp_beacon(&payload, src_ok, &identity.device_id, 1234).is_none()
        );

        // Tampered fields must fail signature verification.
        let mut tampered: UdpBeacon = serde_json::from_slice(&payload).unwrap();
        tampered.port = 45999;
        let tampered_bytes = serde_json::to_vec(&tampered).unwrap();
        assert!(parse_and_verify_udp_beacon(&tampered_bytes, src_ok, "other-device", 1234).is_none());

        // Legacy v2 beacon must be rejected.
        let mut legacy: UdpBeacon = serde_json::from_slice(&payload).unwrap();
        legacy.magic = "FTV2_BEACON".to_string();
        legacy.protocol_version = 2;
        let legacy_bytes = serde_json::to_vec(&legacy).unwrap();
        assert!(parse_and_verify_udp_beacon(&legacy_bytes, src_ok, "other-device", 1234).is_none());

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn test_upsert_peer_ignores_legacy_and_preserves_fresh_udp_ip() {
        let peers = Arc::new(RwLock::new(HashMap::new()));
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_c = Arc::clone(&calls);
        let cb: Arc<dyn Fn(Vec<PeerInfo>) + Send + Sync> = Arc::new(move |_| {
            calls_c.fetch_add(1, Ordering::SeqCst);
        });

        let legacy = PeerInfo {
            id: "peer-v2".to_string(),
            name: "Old".to_string(),
            ip: "192.168.1.20".to_string(),
            port: 45889,
            pubkey_hex: String::new(),
            protocol_version: 2,
            capabilities: Vec::new(),
            last_seen_unix: 1000,
        };
        upsert_peer(&peers, legacy, PeerSource::Udp, &cb).await;
        assert!(peers.read().await.is_empty());
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        let udp_v3 = PeerInfo {
            id: "peer-1".to_string(),
            name: "Node-1".to_string(),
            ip: "192.168.1.50".to_string(),
            port: 45889,
            pubkey_hex: "aa".repeat(32),
            protocol_version: 3,
            capabilities: parse_capabilities(BEACON_CAPS),
            last_seen_unix: 1000,
        };
        upsert_peer(&peers, udp_v3, PeerSource::Udp, &cb).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Fresh UDP IP must not be overwritten by mDNS.
        let mdns_fresh = PeerInfo {
            id: "peer-1".to_string(),
            name: "Node-1".to_string(),
            ip: "192.168.1.88".to_string(),
            port: 45889,
            pubkey_hex: "aa".repeat(32),
            protocol_version: 3,
            capabilities: parse_capabilities("tls13, block-root-v3, text-v1"),
            last_seen_unix: 1005,
        };
        upsert_peer(&peers, mdns_fresh, PeerSource::Mdns, &cb).await;
        {
            let guard = peers.read().await;
            let entry = guard.get("peer-1").unwrap();
            assert_eq!(entry.info.ip, "192.168.1.50");
            assert!(entry.capabilities.iter().any(|c| c == "text-v1"));
            assert_eq!(entry.info.capabilities, entry.capabilities);
            assert!(entry.mdns_active);
            assert_eq!(entry.last_udp_seen_unix, Some(1000));
            assert_eq!(entry.last_mdns_seen_unix, Some(1005));
        }

        // Once UDP is stale (> PEER_TTL_SECS), mDNS can update the IP.
        let mdns_after_ttl = PeerInfo {
            id: "peer-1".to_string(),
            name: "Node-1".to_string(),
            ip: "192.168.1.88".to_string(),
            port: 45889,
            pubkey_hex: "aa".repeat(32),
            protocol_version: 3,
            capabilities: parse_capabilities(BEACON_CAPS),
            last_seen_unix: 1020,
        };
        upsert_peer(&peers, mdns_after_ttl, PeerSource::Mdns, &cb).await;
        assert_eq!(peers.read().await.get("peer-1").unwrap().info.ip, "192.168.1.88");
    }

    #[tokio::test]
    async fn test_mark_mdns_removed_and_reaper_expiry() {
        let peers = Arc::new(RwLock::new(HashMap::new()));
        let fullname_to_id = Arc::new(RwLock::new(HashMap::new()));
        let cb: Arc<dyn Fn(Vec<PeerInfo>) + Send + Sync> = Arc::new(|_| {});

        // Peer A: mDNS + fresh UDP
        upsert_peer(
            &peers,
            PeerInfo {
                id: "peer-a".to_string(),
                name: "A".to_string(),
                ip: "192.168.1.10".to_string(),
                port: 45889,
                pubkey_hex: "11".repeat(32),
                protocol_version: 3,
                capabilities: parse_capabilities(BEACON_CAPS),
                last_seen_unix: 1000,
            },
            PeerSource::Udp,
            &cb,
        )
        .await;
        upsert_peer(
            &peers,
            PeerInfo {
                id: "peer-a".to_string(),
                name: "A".to_string(),
                ip: "192.168.1.10".to_string(),
                port: 45889,
                pubkey_hex: "11".repeat(32),
                protocol_version: 3,
                capabilities: parse_capabilities(BEACON_CAPS),
                last_seen_unix: 1001,
            },
            PeerSource::Mdns,
            &cb,
        )
        .await;

        // Removing mDNS while UDP is fresh keeps peer-a with mdns_active = false.
        mark_mdns_removed_at(&peers, "peer-a", &cb, 1005).await;
        assert!(!peers.read().await.get("peer-a").unwrap().mdns_active);

        // Peer B: mDNS-only reachable TCP listener
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let reachable_port = listener.local_addr().unwrap().port();
        let accept_task = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        // Peer C: mDNS-only unreachable port
        let closed_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let now = now_unix_secs();
        {
            let mut guard = peers.write().await;
            guard.insert(
                "peer-b".to_string(),
                PeerEntry {
                    info: PeerInfo {
                        id: "peer-b".to_string(),
                        name: "B".to_string(),
                        ip: "127.0.0.1".to_string(),
                        port: reachable_port,
                        pubkey_hex: "22".repeat(32),
                        protocol_version: 3,
                        capabilities: parse_capabilities(BEACON_CAPS),
                        last_seen_unix: now.saturating_sub(60),
                    },
                    capabilities: parse_capabilities(BEACON_CAPS),
                    mdns_active: true,
                    last_udp_seen_unix: None,
                    last_mdns_seen_unix: Some(now.saturating_sub(60)),
                },
            );
            guard.insert(
                "peer-c".to_string(),
                PeerEntry {
                    info: PeerInfo {
                        id: "peer-c".to_string(),
                        name: "C".to_string(),
                        ip: "127.0.0.1".to_string(),
                        port: closed_port,
                        pubkey_hex: "33".repeat(32),
                        protocol_version: 3,
                        capabilities: parse_capabilities(BEACON_CAPS),
                        last_seen_unix: now.saturating_sub(60),
                    },
                    capabilities: parse_capabilities(BEACON_CAPS),
                    mdns_active: true,
                    last_udp_seen_unix: None,
                    last_mdns_seen_unix: Some(now.saturating_sub(60)),
                },
            );
        }
        {
            let mut map = fullname_to_id.write().await;
            map.insert("ft-peer-a._fasttransfer._tcp.local.".to_string(), "peer-a".to_string());
            map.insert("ft-peer-b._fasttransfer._tcp.local.".to_string(), "peer-b".to_string());
            map.insert("ft-peer-c._fasttransfer._tcp.local.".to_string(), "peer-c".to_string());
        }

        reap_peers_once_at(&peers, &fullname_to_id, &cb, now).await;
        let _ = accept_task.await;

        let guard = peers.read().await;
        assert!(!guard.contains_key("peer-a"), "stale UDP + !mdns_active must expire");
        assert!(guard.contains_key("peer-b"), "reachable mDNS peer must stay");
        assert!(
            guard.get("peer-b").unwrap().last_mdns_seen_unix.unwrap() >= now,
            "reachable mDNS peer timestamp must refresh"
        );
        assert!(!guard.contains_key("peer-c"), "unreachable mDNS peer must be removed");
        drop(guard);

        let map = fullname_to_id.read().await;
        assert!(!map.contains_key("ft-peer-a._fasttransfer._tcp.local."));
        assert!(map.contains_key("ft-peer-b._fasttransfer._tcp.local."));
        assert!(!map.contains_key("ft-peer-c._fasttransfer._tcp.local."));
    }

    #[test]
    fn test_is_ip_on_local_lan_and_interfaces() {
        let ifaces = vec![LanInterface {
            name: "Wi-Fi".to_string(),
            ip: Ipv4Addr::new(100, 64, 1, 10),
            netmask: Ipv4Addr::new(255, 255, 255, 0),
            broadcast: Ipv4Addr::new(100, 64, 1, 255),
            is_virtual: false,
        }];

        // Loopback gating
        let lo_v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let lo_v6 = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
        assert!(is_ip_on_local_lan(lo_v4, true));
        assert!(is_ip_on_local_lan(lo_v6, true));
        assert!(!is_ip_on_local_lan(lo_v4, false));
        assert!(!is_ip_on_local_lan(lo_v6, false));

        // RFC1918 private IPv4
        assert!(is_ip_on_local_lan(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)), false));
        assert!(is_ip_on_local_lan(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), false));
        assert!(is_ip_on_local_lan(IpAddr::V4(Ipv4Addr::new(172, 16, 5, 9)), false));

        // Public / link-local / IPv6 rejected
        assert!(!is_ip_on_local_lan(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), true));
        assert!(!is_ip_on_local_lan(IpAddr::V4(Ipv4Addr::new(169, 254, 10, 1)), true));
        assert!(!is_ip_on_local_lan(
            IpAddr::V6("fe80::1".parse().unwrap()),
            true
        ));

        // Subnet match on CGNAT interface vs different subnet
        assert!(is_ip_on_interfaces(
            IpAddr::V4(Ipv4Addr::new(100, 64, 1, 99)),
            &ifaces,
            false
        ));
        assert!(!is_ip_on_interfaces(
            IpAddr::V4(Ipv4Addr::new(100, 64, 2, 99)),
            &ifaces,
            false
        ));

        // list_usable_lan_interfaces deduplicates by IP and returns valid IP strings
        let listed = list_usable_lan_interfaces();
        let unique_ips: HashSet<&str> = listed.iter().map(|i| i.ip.as_str()).collect();
        assert_eq!(unique_ips.len(), listed.len());
    }
}
