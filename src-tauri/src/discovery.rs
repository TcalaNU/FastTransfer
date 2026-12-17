//! LAN peer discovery using mDNS with a UDP broadcast fallback.
//!
//! FastTransfer v2 — by TcalaNU (https://github.com/TcalaNU)

use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::RwLock;
use tokio::time::{self, Duration};

pub const SERVICE_TYPE: &str = "_fasttransfer._tcp.local.";
pub const UDP_BROADCAST_PORT: u16 = 45888;
pub const PEER_TTL_SECS: u64 = 10;

const BEACON_MAGIC: &str = "FTV2_BEACON";
const BROADCAST_INTERVAL_SECS: u64 = 2;
const REAPER_INTERVAL_SECS: u64 = 2;
const MAX_ACTIVE_PEERS: usize = 256;
const MAX_PEER_FIELD_LEN: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerInfo {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub port: u16,
    pub last_seen_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalDeviceInfo {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UdpBeacon {
    magic: String,
    id: String,
    name: String,
    ip: String,
    port: u16,
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn detect_local_ip() -> String {
    if let Ok(IpAddr::V4(v4)) = local_ip_address::local_ip() {
        if !v4.is_loopback() && !v4.is_unspecified() {
            return v4.to_string();
        }
    }

    if let Ok(ifaces) = local_ip_address::list_afinet_netifas() {
        if let Some((_, IpAddr::V4(v4))) = ifaces.iter().find(|(_, ip)| {
            matches!(
                ip,
                IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_link_local() && !v4.is_unspecified()
            )
        }) {
            return v4.to_string();
        }

        if let Some((_, IpAddr::V4(v4))) = ifaces.iter().find(|(_, ip)| {
            matches!(ip, IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified())
        }) {
            return v4.to_string();
        }
    }

    if let Ok(IpAddr::V4(v4)) = local_ip_address::local_ip() {
        return v4.to_string();
    }

    "127.0.0.1".to_string()
}

pub fn detect_hostname() -> String {
    hostname::get()
        .ok()
        .map(|os| os.to_string_lossy().trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "FastTransfer-PC".to_string())
}

pub async fn get_sorted_peers(peers: &Arc<RwLock<HashMap<String, PeerInfo>>>) -> Vec<PeerInfo> {
    let guard = peers.read().await;
    sort_peers(&guard)
}

pub fn start_discovery(
    local: LocalDeviceInfo,
    peers: Arc<RwLock<HashMap<String, PeerInfo>>>,
    on_peers_changed: Arc<dyn Fn(Vec<PeerInfo>) + Send + Sync>,
) -> Result<(), String> {
    // Best-effort mDNS; UDP broadcast still runs even if multicast is blocked.
    start_mdns(
        local.clone(),
        Arc::clone(&peers),
        Arc::clone(&on_peers_changed),
    );

    // UDP broadcast broadcaster + listener
    let std_socket = create_udp_socket()?;
    let payload = serde_json::to_vec(&UdpBeacon {
        magic: BEACON_MAGIC.to_string(),
        id: local.id.clone(),
        name: local.name.clone(),
        ip: local.ip.clone(),
        port: local.port,
    })
    .map_err(|e| format!("failed to serialize UDP discovery beacon: {e}"))?;
    let targets = broadcast_targets(&local.ip);

    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        let tokio_sock = UdpSocket::from_std(std_socket)
            .map_err(|e| format!("failed to adopt UDP socket into tokio: {e}"))?;
        spawn_udp_tasks(
            &handle,
            Arc::new(tokio_sock),
            payload,
            targets,
            local,
            Arc::clone(&peers),
            Arc::clone(&on_peers_changed),
        );
    } else {
        let peers_for_udp = Arc::clone(&peers);
        let cb_for_udp = Arc::clone(&on_peers_changed);
        tauri::async_runtime::spawn(async move {
            match UdpSocket::from_std(std_socket) {
                Ok(tokio_sock) => {
                    let handle = tokio::runtime::Handle::current();
                    spawn_udp_tasks(
                        &handle,
                        Arc::new(tokio_sock),
                        payload,
                        targets,
                        local,
                        peers_for_udp,
                        cb_for_udp,
                    );
                }
                Err(e) => {
                    eprintln!("[discovery] Failed to adopt UDP socket into async runtime: {e}");
                }
            }
        });
    }

    // Expire stale peers after PEER_TTL_SECS without a beacon
    spawn_task(async move {
        let mut ticker = time::interval(Duration::from_secs(REAPER_INTERVAL_SECS));
        ticker.set_missed_tick_behavior(time::MissedTickBehavior::Skip);

        loop {
            ticker.tick().await;
            let now = now_unix_secs();
            let updated = {
                let mut guard = peers.write().await;
                let before = guard.len();
                guard.retain(|_, peer| now.saturating_sub(peer.last_seen_unix) <= PEER_TTL_SECS);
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

fn start_mdns(
    local: LocalDeviceInfo,
    peers: Arc<RwLock<HashMap<String, PeerInfo>>>,
    on_peers_changed: Arc<dyn Fn(Vec<PeerInfo>) + Send + Sync>,
) {
    let mdns = match ServiceDaemon::new() {
        Ok(daemon) => daemon,
        Err(e) => {
            eprintln!("[discovery] mDNS daemon init failed (continuing with UDP fallback): {e}");
            return;
        }
    };

    let instance_name = format!("ft-{}", sanitize_dns_label(&local.id, "node"));
    let host_label = sanitize_dns_label(&local.name, "fasttransfer");
    let host_name = format!("{host_label}.local.");
    let port_str = local.port.to_string();
    let properties = [
        ("id", local.id.as_str()),
        ("name", local.name.as_str()),
        ("ip", local.ip.as_str()),
        ("port", port_str.as_str()),
    ];

    let service_info_res = if local.ip.parse::<IpAddr>().is_ok() {
        ServiceInfo::new(
            SERVICE_TYPE,
            &instance_name,
            &host_name,
            local.ip.as_str(),
            local.port,
            &properties[..],
        )
    } else {
        ServiceInfo::new(
            SERVICE_TYPE,
            &instance_name,
            &host_name,
            "",
            local.port,
            &properties[..],
        )
        .map(|info| info.enable_addr_auto())
    };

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

    let receiver = match mdns.browse(SERVICE_TYPE) {
        Ok(rx) => rx,
        Err(e) => {
            eprintln!("[discovery] mDNS browse failed (continuing with UDP fallback): {e}");
            return;
        }
    };

    spawn_task(async move {
        // Keep the mDNS ServiceDaemon alive for the full lifetime of the browse loop.
        let _daemon = mdns;
        let mut fullname_to_id: HashMap<String, String> = HashMap::new();

        while let Ok(event) = receiver.recv_async().await {
            match event {
                ServiceEvent::ServiceResolved(info) => {
                    let fullname = info.get_fullname().to_string();
                    let id = info
                        .get_property_val_str("id")
                        .map(sanitize_peer_field)
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| sanitize_peer_field(&fullname));

                    if id.is_empty() || id == local.id {
                        continue;
                    }

                    let name = info
                        .get_property_val_str("name")
                        .map(sanitize_peer_field)
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| {
                            let host = sanitize_peer_field(
                                info.get_hostname()
                                    .trim_end_matches('.')
                                    .trim_end_matches(".local"),
                            );
                            if host.is_empty() {
                                "FastTransfer Peer".to_string()
                            } else {
                                host
                            }
                        });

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
                        .map(ToString::to_string);

                    let v4_addrs = info.get_addresses_v4();
                    let resolved_v4 = v4_addrs
                        .iter()
                        .find(|ip| !ip.is_loopback() && !ip.is_unspecified())
                        .or_else(|| v4_addrs.iter().next())
                        .map(|ip| ip.to_string());

                    let ip = match (&resolved_v4, &txt_ip) {
                        (Some(rv4), _) if is_usable_lan_ip(rv4) => rv4.clone(),
                        (_, Some(tip)) if is_usable_lan_ip(tip) => tip.clone(),
                        (Some(rv4), _) => rv4.clone(),
                        (None, Some(tip)) => tip.clone(),
                        (None, None) => continue,
                    };

                    fullname_to_id.insert(fullname, id.clone());

                    let peer = PeerInfo {
                        id,
                        name,
                        ip,
                        port,
                        last_seen_unix: now_unix_secs(),
                    };
                    upsert_peer(&peers, peer, &on_peers_changed).await;
                }
                ServiceEvent::ServiceRemoved(_service_type, fullname) => {
                    if let Some(peer_id) = fullname_to_id.remove(&fullname) {
                        remove_peer_by_id(&peers, &peer_id, &on_peers_changed).await;
                    }
                }
                _ => {}
            }
        }

        drop(_daemon);
    });
}

fn create_udp_socket() -> Result<std::net::UdpSocket, String> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| format!("failed to create UDP discovery socket: {e}"))?;

    if let Err(e) = socket.set_reuse_address(true) {
        eprintln!("[discovery] Failed to set SO_REUSEADDR on UDP socket: {e}");
    }

    socket
        .set_broadcast(true)
        .map_err(|e| format!("failed to enable SO_BROADCAST on UDP socket: {e}"))?;

    socket
        .set_nonblocking(true)
        .map_err(|e| format!("failed to set UDP socket nonblocking: {e}"))?;

    let primary_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, UDP_BROADCAST_PORT);
    if let Err(e) = socket.bind(&SockAddr::from(primary_addr)) {
        eprintln!(
            "[discovery] Failed to bind UDP port {UDP_BROADCAST_PORT}: {e}; falling back to ephemeral port"
        );
        let fallback_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
        socket
            .bind(&SockAddr::from(fallback_addr))
            .map_err(|err| format!("failed to bind fallback UDP discovery socket: {err}"))?;
    }

    Ok(std::net::UdpSocket::from(socket))
}

fn broadcast_targets(local_ip: &str) -> Vec<SocketAddr> {
    let mut targets = vec![SocketAddr::from((Ipv4Addr::BROADCAST, UDP_BROADCAST_PORT))];

    if let Ok(v4) = local_ip.trim().parse::<Ipv4Addr>() {
        if !v4.is_loopback() && !v4.is_unspecified() {
            let [a, b, c, _] = v4.octets();
            let subnet_bcast = Ipv4Addr::new(a, b, c, 255);
            if subnet_bcast != Ipv4Addr::BROADCAST {
                targets.push(SocketAddr::from((subnet_bcast, UDP_BROADCAST_PORT)));
            }
        }
    }

    targets
}

fn spawn_udp_tasks(
    handle: &tokio::runtime::Handle,
    socket: Arc<UdpSocket>,
    payload: Vec<u8>,
    targets: Vec<SocketAddr>,
    local: LocalDeviceInfo,
    peers: Arc<RwLock<HashMap<String, PeerInfo>>>,
    on_peers_changed: Arc<dyn Fn(Vec<PeerInfo>) + Send + Sync>,
) {
    // Broadcaster task
    let send_sock = Arc::clone(&socket);
    handle.spawn(async move {
        let mut ticker = time::interval(Duration::from_secs(BROADCAST_INTERVAL_SECS));
        ticker.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        let mut last_error: Option<String> = None;

        loop {
            ticker.tick().await;
            for target in &targets {
                match send_sock.send_to(&payload, *target).await {
                    Ok(_) => {
                        last_error = None;
                    }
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
    });

    // Listener task
    handle.spawn(async move {
        let mut buf = vec![0u8; 4096];

        loop {
            match socket.recv_from(&mut buf).await {
                Ok((len, src_addr)) => {
                    let Ok(beacon) = serde_json::from_slice::<UdpBeacon>(&buf[..len]) else {
                        continue;
                    };

                    if beacon.magic != BEACON_MAGIC {
                        continue;
                    }

                    let peer_id = sanitize_peer_field(&beacon.id);
                    if peer_id.is_empty() || peer_id == local.id || beacon.port == 0 {
                        continue;
                    }

                    // Prefer actual UDP packet source IP over self-reported payload IP to prevent spoofing.
                    let src_ip = src_addr.ip().to_string();
                    let trimmed_ip = beacon.ip.trim();
                    let ip = if is_usable_lan_ip(&src_ip) {
                        src_ip
                    } else if is_usable_lan_ip(trimmed_ip) {
                        trimmed_ip.to_string()
                    } else {
                        src_ip
                    };

                    let trimmed_name = sanitize_peer_field(&beacon.name);
                    let name = if trimmed_name.is_empty() {
                        "FastTransfer Peer".to_string()
                    } else {
                        trimmed_name
                    };

                    let peer = PeerInfo {
                        id: peer_id,
                        name,
                        ip,
                        port: beacon.port,
                        last_seen_unix: now_unix_secs(),
                    };
                    upsert_peer(&peers, peer, &on_peers_changed).await;
                }
                Err(e) => {
                    // On Windows, ICMP Port Unreachable can trigger WSAECONNRESET (10054) on UDP.
                    if e.raw_os_error() != Some(10054) {
                        eprintln!("[discovery] UDP recv_from error: {e}");
                    }
                    time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    });
}

async fn upsert_peer(
    peers: &Arc<RwLock<HashMap<String, PeerInfo>>>,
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
                existing.name != peer.name || existing.ip != peer.ip || existing.port != peer.port
            }
            None => true,
        };
        guard.insert(peer.id.clone(), peer);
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

async fn remove_peer_by_id(
    peers: &Arc<RwLock<HashMap<String, PeerInfo>>>,
    peer_id: &str,
    on_peers_changed: &Arc<dyn Fn(Vec<PeerInfo>) + Send + Sync>,
) {
    let updated = {
        let mut guard = peers.write().await;
        if guard.remove(peer_id).is_some() {
            Some(sort_peers(&guard))
        } else {
            None
        }
    };

    if let Some(sorted) = updated {
        on_peers_changed(sorted);
    }
}

fn sort_peers(map: &HashMap<String, PeerInfo>) -> Vec<PeerInfo> {
    let mut list: Vec<PeerInfo> = map.values().cloned().collect();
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

fn sanitize_peer_field(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_PEER_FIELD_LEN)
        .collect()
}

fn is_usable_lan_ip(ip: &str) -> bool {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => !v4.is_loopback() && !v4.is_unspecified(),
        Ok(IpAddr::V6(v6)) => !v6.is_loopback() && !v6.is_unspecified(),
        Err(_) => false,
    }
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
