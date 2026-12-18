//! LAN peer discovery using authenticated mDNS and multi-NIC UDP broadcast.
//!
//! FastTransfer v2 — by TcalaNU (https://github.com/TcalaNU)

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use if_addrs::IfAddr;
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::UdpSocket;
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
const LEGACY_BEACON_MAGIC: &str = "FTV2_BEACON";
const BEACON_CAPS: &str = "tls13,block-root-v3";
const BROADCAST_INTERVAL_SECS: u64 = 2;
const INTERFACE_POLL_INTERVAL_SECS: u64 = 4;
const REAPER_INTERVAL_SECS: u64 = 2;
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
    pub legacy_v2: bool,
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
    pub mdns_active: bool,
    pub last_udp_seen_unix: Option<u64>,
}

#[derive(Debug, Clone)]
struct LanInterface {
    ip: Ipv4Addr,
    broadcast: Ipv4Addr,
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

fn enumerate_lan_interfaces() -> Vec<LanInterface> {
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
                let entry = LanInterface {
                    ip: v4_info.ip,
                    broadcast,
                };
                if is_virtual_interface_name(&iface.name) {
                    fallback.push(entry);
                } else {
                    preferred.push(entry);
                }
            }
        }
    }

    if !preferred.is_empty() {
        return preferred;
    }
    if !fallback.is_empty() {
        return fallback;
    }

    if let Ok(IpAddr::V4(v4)) = local_ip_address::local_ip() {
        if is_usable_lan_v4(v4) {
            let [a, b, c, _] = v4.octets();
            return vec![LanInterface {
                ip: v4,
                broadcast: Ipv4Addr::new(a, b, c, 255),
            }];
        }
    }

    Vec::new()
}

pub fn detect_local_ip() -> String {
    let ifaces = enumerate_lan_interfaces();
    if let Ok(IpAddr::V4(primary)) = local_ip_address::local_ip() {
        if ifaces.iter().any(|i| i.ip == primary) {
            return primary.to_string();
        }
    }
    if let Some(first) = ifaces.first() {
        return first.ip.to_string();
    }
    "127.0.0.1".to_string()
}

pub fn detect_hostname() -> String {
    hostname::get()
        .ok()
        .map(|os| sanitize_display_name(&os.to_string_lossy(), "FastTransfer-PC", MAX_PEER_FIELD_LEN))
        .unwrap_or_else(|| "FastTransfer-PC".to_string())
}

fn broadcast_targets() -> Vec<SocketAddr> {
    let mut targets = vec![SocketAddr::from((Ipv4Addr::BROADCAST, UDP_BROADCAST_PORT))];
    for iface in enumerate_lan_interfaces() {
        let addr = SocketAddr::from((iface.broadcast, UDP_BROADCAST_PORT));
        if !targets.contains(&addr) {
            targets.push(addr);
        }
    }
    targets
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
        capabilities: vec!["tls13".to_string(), "block-root-v3".to_string()],
        pubkey_hex: identity.pubkey_hex.clone(),
        sig_hex,
    };
    serde_json::to_vec(&beacon)
        .map_err(|e| format!("failed to serialize UDP discovery beacon: {e}"))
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
) -> Result<(), String> {
    let initial_local = local_info
        .try_read()
        .map(|g| g.clone())
        .map_err(|_| "local_info lock unavailable during startup".to_string())?;

    let mdns_ok = start_mdns(
        identity.clone(),
        initial_local.clone(),
        Arc::clone(&local_info),
        Arc::clone(&peers),
        shutdown_rx.clone(),
        Arc::clone(&on_peers_changed),
    );

    let recv_sock_res = create_udp_recv_socket_with_retry();
    let (recv_sock, udp_degraded, status_msg) = match recv_sock_res {
        Ok(sock) => (Some(sock), false, None),
        Err(e) => {
            eprintln!("[discovery] UDP port {UDP_BROADCAST_PORT} unavailable: {e}");
            (
                None,
                true,
                Some(format!(
                    "UDP port {UDP_BROADCAST_PORT} sedang dipakai proses lain; mode terima beacon via mDNS."
                )),
            )
        }
    };

    on_status_changed(DiscoveryStatusEvent {
        mdns_active: mdns_ok,
        udp_listening: recv_sock.is_some(),
        udp_degraded,
        message: status_msg,
    });

    let initial_payload = Arc::new(RwLock::new(build_signed_beacon_payload(
        &identity,
        &initial_local.name,
        &initial_local.ip,
        initial_local.port,
    )?));
    let targets = Arc::new(RwLock::new(broadcast_targets()));

    let peers_for_udp = Arc::clone(&peers);
    let cb_for_udp = Arc::clone(&on_peers_changed);
    let local_id_for_recv = initial_local.id.clone();

    // Per-NIC UDP broadcaster (`AUD-026`) so multi-NIC Windows hosts emit on every physical LAN adapter.
    let payload_for_bcast = Arc::clone(&initial_payload);
    let targets_for_bcast = Arc::clone(&targets);
    let mut bcast_shutdown = shutdown_rx.clone();
    spawn_task(async move {
        let fallback_send = create_udp_send_socket(Ipv4Addr::UNSPECIFIED)
            .ok()
            .and_then(|s| UdpSocket::from_std(s).ok());
        let mut nic_sockets: HashMap<Ipv4Addr, UdpSocket> = HashMap::new();
        let mut ticker = time::interval(Duration::from_secs(BROADCAST_INTERVAL_SECS));
        ticker.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        let mut last_error: Option<String> = None;

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let payload_bytes = payload_for_bcast.read().await.clone();
                    let ifaces = enumerate_lan_interfaces();
                    let mut sent_any = false;

                    // Drop stale interface sockets
                    nic_sockets.retain(|ip, _| ifaces.iter().any(|i| i.ip == *ip));

                    for iface in &ifaces {
                        if let std::collections::hash_map::Entry::Vacant(e) =
                            nic_sockets.entry(iface.ip)
                        {
                            if let Ok(std_s) = create_udp_send_socket(iface.ip) {
                                if let Ok(ts) = UdpSocket::from_std(std_s) {
                                    e.insert(ts);
                                }
                            }
                        }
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
                            let target_list = targets_for_bcast.read().await.clone();
                            for target in target_list {
                                match sock.send_to(&payload_bytes, target).await {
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
                res = bcast_shutdown.changed() => {
                    if res.is_err() || *bcast_shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    });

    if let Some(std_recv) = recv_sock {
        let mut recv_shutdown = shutdown_rx.clone();
        spawn_task(async move {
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
                                let Ok(beacon) = serde_json::from_slice::<UdpBeacon>(&buf[..len]) else {
                                    continue;
                                };
                                let src_ip = src_addr.ip().to_string();
                                if !is_usable_lan_ip(&src_ip) {
                                    continue;
                                }
                                let peer_id = sanitize_display_name(&beacon.id, "", MAX_PEER_FIELD_LEN);
                                if peer_id.is_empty() || peer_id == local_id_for_recv || beacon.port == 0 {
                                    continue;
                                }
                                let peer_name = sanitize_display_name(
                                    &beacon.name,
                                    "FastTransfer Peer",
                                    MAX_PEER_FIELD_LEN,
                                );

                                if beacon.magic == LEGACY_BEACON_MAGIC && beacon.protocol_version < 3 {
                                    let peer = PeerInfo {
                                        id: peer_id,
                                        name: peer_name,
                                        ip: src_ip,
                                        port: beacon.port,
                                        pubkey_hex: String::new(),
                                        protocol_version: 2,
                                        legacy_v2: true,
                                        last_seen_unix: now_unix_secs(),
                                    };
                                    upsert_udp_peer(&peers_for_udp, peer, &cb_for_udp).await;
                                    continue;
                                }

                                if beacon.magic != BEACON_MAGIC || beacon.protocol_version < 3 {
                                    continue;
                                }
                                let caps = beacon.capabilities.join(",");
                                if !verify_beacon_signature(
                                    &peer_id,
                                    &peer_name,
                                    beacon.ip.trim(),
                                    beacon.port,
                                    beacon.protocol_version,
                                    &caps,
                                    &beacon.pubkey_hex,
                                    &beacon.sig_hex,
                                ) {
                                    continue;
                                }

                                let peer = PeerInfo {
                                    id: peer_id,
                                    name: peer_name,
                                    ip: src_ip,
                                    port: beacon.port,
                                    pubkey_hex: beacon.pubkey_hex,
                                    protocol_version: beacon.protocol_version,
                                    legacy_v2: false,
                                    last_seen_unix: now_unix_secs(),
                                };
                                upsert_udp_peer(&peers_for_udp, peer, &cb_for_udp).await;
                            }
                            Err(e) => {
                                if e.raw_os_error() != Some(10054) {
                                    eprintln!("[discovery] UDP recv_from error: {e}");
                                }
                                time::sleep(Duration::from_millis(100)).await;
                            }
                        }
                    }
                    res = recv_shutdown.changed() => {
                        if res.is_err() || *recv_shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        });
    }

    // Dynamic interface monitor: refreshes local_info + UDP targets + beacon payload (AUD-025)
    let mut iface_shutdown = shutdown_rx.clone();
    let local_for_mon = Arc::clone(&local_info);
    let identity_for_mon = identity.clone();
    spawn_task(async move {
        let mut ticker = time::interval(Duration::from_secs(INTERFACE_POLL_INTERVAL_SECS));
        ticker.set_missed_tick_behavior(time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let new_ip = detect_local_ip();
                    let new_targets = broadcast_targets();
                    {
                        let mut tg = targets.write().await;
                        *tg = new_targets;
                    }
                    let maybe_updated = {
                        let mut guard = local_for_mon.write().await;
                        if guard.ip != new_ip {
                            guard.ip = new_ip;
                            Some(guard.clone())
                        } else {
                            None
                        }
                    };
                    if let Some(updated) = maybe_updated {
                        if let Ok(new_payload) = build_signed_beacon_payload(
                            &identity_for_mon,
                            &updated.name,
                            &updated.ip,
                            updated.port,
                        ) {
                            *initial_payload.write().await = new_payload;
                        }
                        on_local_info_changed(updated);
                    }
                }
                res = iface_shutdown.changed() => {
                    if res.is_err() || *iface_shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    });

    // Reaper: expires peers only when !mdns_active AND UDP TTL elapsed (AUD-024)
    let mut reaper_shutdown = shutdown_rx;
    spawn_task(async move {
        let mut ticker = time::interval(Duration::from_secs(REAPER_INTERVAL_SECS));
        ticker.set_missed_tick_behavior(time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let now = now_unix_secs();
                    let updated = {
                        let mut guard = peers.write().await;
                        let before = guard.len();
                        guard.retain(|_, entry| {
                            if entry.mdns_active {
                                return true;
                            }
                            match entry.last_udp_seen_unix {
                                Some(seen) => now.saturating_sub(seen) <= PEER_TTL_SECS,
                                None => false,
                            }
                        });
                        if guard.len() != before {
                            Some(sort_peers(&guard))
                        } else {
                            None
                        }
                    };

                    if let Some(sorted) = updated {
                        on_peers_changed(sorted);
                    }
                }
                res = reaper_shutdown.changed() => {
                    if res.is_err() || *reaper_shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    });

    Ok(())
}

fn spawn_task<F>(future: F)
where
    F: Future<Output = ()> + Send + 'static,
{
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(future);
    } else {
        tauri::async_runtime::spawn(future);
    }
}

fn register_mdns_service(
    mdns: &ServiceDaemon,
    identity: &DeviceIdentity,
    local: &LocalDeviceInfo,
) {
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
        "",
        local.port,
        &properties[..],
    )
    .map(|info| info.enable_addr_auto());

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

fn start_mdns(
    identity: DeviceIdentity,
    local: LocalDeviceInfo,
    local_info: Arc<RwLock<LocalDeviceInfo>>,
    peers: Arc<RwLock<HashMap<String, PeerEntry>>>,
    mut shutdown_rx: watch::Receiver<bool>,
    on_peers_changed: Arc<dyn Fn(Vec<PeerInfo>) + Send + Sync>,
) -> bool {
    let mdns = match ServiceDaemon::new() {
        Ok(daemon) => daemon,
        Err(e) => {
            eprintln!("[discovery] mDNS daemon init failed (continuing with UDP fallback): {e}");
            return false;
        }
    };

    register_mdns_service(&mdns, &identity, &local);

    let receiver = match mdns.browse(SERVICE_TYPE) {
        Ok(rx) => rx,
        Err(e) => {
            eprintln!("[discovery] mDNS browse failed (continuing with UDP fallback): {e}");
            let _ = mdns.shutdown();
            return false;
        }
    };

    spawn_task(async move {
        let mut fullname_to_id: HashMap<String, String> = HashMap::new();
        let mut last_registered_ip = local.ip.clone();
        let mut check_ticker = time::interval(Duration::from_secs(INTERFACE_POLL_INTERVAL_SECS));
        check_ticker.set_missed_tick_behavior(time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = check_ticker.tick() => {
                    let cur_local = local_info.read().await.clone();
                    if cur_local.ip != last_registered_ip {
                        last_registered_ip = cur_local.ip.clone();
                        register_mdns_service(&mdns, &identity, &cur_local);
                    }
                }
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                ev = receiver.recv_async() => {
                    let Ok(event) = ev else {
                        break;
                    };
                    match event {
                        ServiceEvent::ServiceResolved(info) => {
                            let fullname = info.get_fullname().to_string();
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

                            let ver = info
                                .get_property_val_str("ver")
                                .and_then(|v| v.trim().parse::<u16>().ok())
                                .unwrap_or(2);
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

                            let txt_ip = info
                                .get_property_val_str("ip")
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .unwrap_or("");
                            let resolved_v4 = info
                                .get_addresses()
                                .iter()
                                .find_map(|addr| match addr {
                                    IpAddr::V4(v4) if is_usable_lan_v4(*v4) => Some(v4.to_string()),
                                    _ => None,
                                });

                            let ip = match resolved_v4 {
                                Some(rv4) => rv4,
                                None if is_usable_lan_ip(txt_ip) => txt_ip.to_string(),
                                None => continue,
                            };

                            if ver < 3 {
                                if fullname_to_id.len() >= MAX_ACTIVE_PEERS
                                    && !fullname_to_id.contains_key(&fullname)
                                {
                                    continue;
                                }
                                fullname_to_id.insert(fullname, id.clone());
                                let peer = PeerInfo {
                                    id,
                                    name,
                                    ip,
                                    port,
                                    pubkey_hex: String::new(),
                                    protocol_version: ver,
                                    legacy_v2: true,
                                    last_seen_unix: now_unix_secs(),
                                };
                                upsert_mdns_peer(&peers, peer, &on_peers_changed).await;
                                continue;
                            }

                            let pk_hex = info.get_property_val_str("pk").map(str::trim).unwrap_or("");
                            let sig_hex = info.get_property_val_str("sig").map(str::trim).unwrap_or("");
                            let caps = info.get_property_val_str("caps").unwrap_or("");

                            if !verify_beacon_signature(&id, &name, txt_ip, port, ver, caps, pk_hex, sig_hex) {
                                continue;
                            }

                            if fullname_to_id.len() >= MAX_ACTIVE_PEERS
                                && !fullname_to_id.contains_key(&fullname)
                            {
                                continue;
                            }
                            fullname_to_id.insert(fullname, id.clone());

                            let peer = PeerInfo {
                                id,
                                name,
                                ip,
                                port,
                                pubkey_hex: pk_hex.to_string(),
                                protocol_version: ver,
                                legacy_v2: false,
                                last_seen_unix: now_unix_secs(),
                            };
                            upsert_mdns_peer(&peers, peer, &on_peers_changed).await;
                        }
                        ServiceEvent::ServiceRemoved(_service_type, fullname) => {
                            if let Some(peer_id) = fullname_to_id.remove(&fullname) {
                                mark_mdns_removed(&peers, &peer_id, &on_peers_changed).await;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        let _ = mdns.shutdown();
    });

    true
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
fn set_windows_exclusive_addr(socket: &Socket) -> std::io::Result<()> {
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

async fn upsert_udp_peer(
    peers: &Arc<RwLock<HashMap<String, PeerEntry>>>,
    peer: PeerInfo,
    on_peers_changed: &Arc<dyn Fn(Vec<PeerInfo>) + Send + Sync>,
) {
    let updated = {
        let mut guard = peers.write().await;
        if !guard.contains_key(&peer.id) && guard.len() >= MAX_ACTIVE_PEERS {
            return;
        }
        let now = peer.last_seen_unix;
        let changed = match guard.get(&peer.id) {
            Some(existing) => {
                existing.info.name != peer.name
                    || existing.info.ip != peer.ip
                    || existing.info.port != peer.port
                    || existing.info.pubkey_hex != peer.pubkey_hex
            }
            None => true,
        };
        let mdns_active = guard.get(&peer.id).is_some_and(|e| e.mdns_active);
        guard.insert(
            peer.id.clone(),
            PeerEntry {
                info: peer,
                mdns_active,
                last_udp_seen_unix: Some(now),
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

async fn upsert_mdns_peer(
    peers: &Arc<RwLock<HashMap<String, PeerEntry>>>,
    peer: PeerInfo,
    on_peers_changed: &Arc<dyn Fn(Vec<PeerInfo>) + Send + Sync>,
) {
    let updated = {
        let mut guard = peers.write().await;
        if !guard.contains_key(&peer.id) && guard.len() >= MAX_ACTIVE_PEERS {
            return;
        }
        let changed = match guard.get(&peer.id) {
            Some(existing) => {
                existing.info.name != peer.name
                    || existing.info.ip != peer.ip
                    || existing.info.port != peer.port
                    || existing.info.pubkey_hex != peer.pubkey_hex
            }
            None => true,
        };
        let last_udp = guard.get(&peer.id).and_then(|e| e.last_udp_seen_unix);
        guard.insert(
            peer.id.clone(),
            PeerEntry {
                info: peer,
                mdns_active: true,
                last_udp_seen_unix: last_udp,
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
    let updated = {
        let mut guard = peers.write().await;
        let now = now_unix_secs();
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
