//! Best-effort local socket -> application attribution (Linux `/proc`).
//!
//! DNS and transparent-proxy connections are owned by the application that
//! opened the local socket. Linux exposes socket inodes in
//! `/proc/net/{udp,udp6,tcp,tcp6}` and links them back to a PID through
//! `/proc/<pid>/fd`, which lets the daemon show which application sent a
//! blocked query/request without installing any kernel module.
//!
//! When a desktop uses `systemd-resolved` as its stub resolver, the daemon sees
//! systemd-resolved's upstream socket instead of the original browser/curl
//! socket. In that case we look for local applications with a pending UDP
//! socket connected to the loopback DNS stub and attribute the request to the
//! waiting application when it is unambiguous. Everything is best-effort: on
//! other platforms, without permissions, or when several applications look
//! equally likely, lookup returns `None` and callers record an unknown source.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SocketApp {
    pub uid: Option<u32>,
    pub pid: Option<u32>,
    pub name: String,
}

const CACHE_TTL: Duration = Duration::from_millis(1500);
const STUB_CACHE_TTL: Duration = Duration::from_millis(250);

type Cache = Mutex<HashMap<String, (Instant, Option<SocketApp>)>>;

fn cache() -> &'static Cache {
    static CACHE: OnceLock<Cache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Attribute a local client socket (UDP DNS query, or either protocol when the
/// transport is not known).
pub fn app_for_client(client: &str) -> Option<SocketApp> {
    let addr: SocketAddr = client.parse().ok()?;
    let v6 = addr.ip().is_ipv6();
    let tables: &[&str] = if v6 { &["udp6", "tcp6"] } else { &["udp", "tcp"] };
    let direct = tables.iter().find_map(|table| lookup_table(table, addr));
    match direct {
        Some(app) if !is_stub_resolver(&app.name) => Some(app),
        Some(_) => pending_stub_client(),
        None => None,
    }
}

/// Attribute a transparent-proxy TCP client (the local socket is always TCP).
pub fn app_for_tcp_client(client: &str) -> Option<SocketApp> {
    let addr: SocketAddr = client.parse().ok()?;
    let table = if addr.ip().is_ipv6() { "tcp6" } else { "tcp" };
    let app = lookup_table(table, addr)?;
    if is_stub_resolver(&app.name) {
        pending_stub_client()
    } else {
        Some(app)
    }
}

fn is_stub_resolver(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("systemd-resolv")
}

fn lookup_table(table: &str, addr: SocketAddr) -> Option<SocketApp> {
    let key = format!("{table}:{}", addr);
    {
        let cache = cache().lock().unwrap();
        if let Some((at, value)) = cache.get(&key) {
            if at.elapsed() < CACHE_TTL {
                return value.clone();
            }
        }
    }
    let found = lookup_table_uncached(table, addr);
    cache()
        .lock()
        .unwrap()
        .insert(key, (Instant::now(), found.clone()));
    found
}

fn lookup_table_uncached(table: &str, addr: SocketAddr) -> Option<SocketApp> {
    let text = fs::read_to_string(format!("/proc/net/{table}")).ok()?;
    let v6 = table.ends_with('6');
    let mut inodes: Vec<(String, Option<u32>)> = Vec::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Some((addr_hex, port_hex)) = cols[1].rsplit_once(':') else { continue };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else { continue };
        if port != addr.port() {
            continue;
        }
        if let Some(local_ip) = parse_proc_ip(addr_hex, v6) {
            if local_ip != addr.ip() {
                continue;
            }
        }
        inodes.push((cols[9].to_string(), cols[7].parse::<u32>().ok()));
    }
    for (inode, uid) in inodes {
        if let Some(pid) = find_pid_for_inode(&inode) {
            return Some(process_info(pid, uid));
        }
    }
    None
}

/// Find an application that currently has a UDP socket waiting on the local
/// systemd-resolved stub (`127.0.0.53:53` / `[::1]:53`). Used only when the
/// daemon's direct peer is systemd-resolved itself, so the real sender can be
/// shown instead of "systemd-resolved".
fn pending_stub_client() -> Option<SocketApp> {
    let key = "pending-stub".to_string();
    {
        let cache = cache().lock().unwrap();
        if let Some((at, value)) = cache.get(&key) {
            if at.elapsed() < STUB_CACHE_TTL {
                return value.clone();
            }
        }
    }
    let found = pending_stub_client_uncached();
    cache()
        .lock()
        .unwrap()
        .insert(key, (Instant::now(), found.clone()));
    found
}

fn pending_stub_client_uncached() -> Option<SocketApp> {
    if let Some(app) = pending_stub_udp_client_uncached() {
        return Some(app);
    }
    pending_varlink_client_uncached()
}

/// Clients using systemd-resolved over its varlink socket don't have a UDP
/// socket to the stub; their connected AF_UNIX socket points at
/// `/run/systemd/resolve/io.systemd.Resolve`. Match those clients through
/// `NETLINK_SOCK_DIAG` (UNIX_DIAG_PEER) and map the client inode back to a PID.
fn pending_varlink_client_uncached() -> Option<SocketApp> {
    #[cfg(target_os = "linux")]
    {
        varlink_client_for_path("/run/systemd/resolve/io.systemd.Resolve")
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn pending_stub_udp_client_uncached() -> Option<SocketApp> {
    let mut candidates: Vec<(String, SocketApp)> = Vec::new();
    for table in ["udp", "udp6"] {
        let Ok(text) = fs::read_to_string(format!("/proc/net/{table}")) else { continue };
        let v6 = table.ends_with('6');
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 {
                continue;
            }
            let Some((_laddr, lport)) = cols[1].rsplit_once(':') else { continue };
            let Ok(lport) = u16::from_str_radix(lport, 16) else { continue };
            // A waiting client socket has an ephemeral local port and remote
            // port 53 on the loopback stub.
            if lport == 0 || lport == 53 {
                continue;
            }
            let Some((raddr, rport)) = cols[2].rsplit_once(':') else { continue };
            let Ok(rport) = u16::from_str_radix(rport, 16) else { continue };
            if rport != 53 {
                continue;
            }
            let remote_ip = parse_proc_ip(raddr, v6);
            if !remote_ip.map(|ip| ip.is_loopback()).unwrap_or(false) {
                continue;
            }
            let inode = cols[9];
            if inode == "0" {
                continue;
            }
            if let Some(pid) = find_pid_for_inode(inode) {
                let uid = cols[7].parse::<u32>().ok();
                let app = process_info(pid, uid);
                if !is_stub_resolver(&app.name) && app.name != "rethinkd" {
                    candidates.push((inode.to_string(), app));
                }
            }
        }
    }
    if candidates.is_empty() {
        return None;
    }
    // Prefer the most common application name among waiting sockets; browsers
    // can have several processes/sockets in flight for one page load.
    let mut counts: HashMap<String, (usize, SocketApp)> = HashMap::new();
    for (_, app) in candidates {
        let entry = counts.entry(app.name.clone()).or_insert((0, app));
        entry.0 += 1;
    }
    let mut ranked: Vec<(usize, SocketApp)> = counts.into_values().collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.name.cmp(&b.1.name)));
    let distinct = ranked.len();
    let (best_count, best) = ranked.into_iter().next()?;
    if distinct > 1 && best_count == 1 {
        // Ambiguous (for example two distinct apps both waiting); keep unknown
        // rather than blaming the wrong application.
        return None;
    }
    Some(best)
}

fn choose_app_candidate(candidates: Vec<SocketApp>) -> Option<SocketApp> {
    if candidates.is_empty() {
        return None;
    }
    let mut counts: HashMap<String, (usize, SocketApp)> = HashMap::new();
    for app in candidates {
        let entry = counts.entry(app.name.clone()).or_insert((0, app));
        entry.0 += 1;
    }
    let mut ranked: Vec<(usize, SocketApp)> = counts.into_values().collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.name.cmp(&b.1.name)));
    let distinct = ranked.len();
    let (best_count, best) = ranked.into_iter().next()?;
    if distinct > 1 && best_count == 1 {
        // Two different applications have an equally plausible waiting socket.
        return None;
    }
    Some(best)
}

#[cfg(target_os = "linux")]
fn varlink_client_for_path(path: &str) -> Option<SocketApp> {
    // `/proc/net/unix` lists both the listening socket and its accepted
    // sockets with the same path, so their peer inodes can be matched
    // directly without reading the resolver process's file descriptors.
    let server_inodes: HashSet<u32> = unix_server_inodes(path).into_iter().collect();
    if server_inodes.is_empty() {
        return None;
    }
    let clients = unix_peer_clients(&server_inodes);
    let mut candidates = Vec::new();
    let mut seen_pids = Vec::new();
    for (inode, uid) in clients {
        let Some(pid) = find_pid_for_inode(&inode.to_string()) else { continue };
        if seen_pids.contains(&pid) {
            continue;
        }
        let app = process_info(pid, uid.or_else(|| proc_uid(pid)));
        if is_stub_resolver(&app.name) || app.name == "rethinkd" {
            continue;
        }
        seen_pids.push(pid);
        candidates.push(app);
    }
    choose_app_candidate(candidates)
}

fn proc_uid(pid: u32) -> Option<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status.lines().find_map(|line| {
        let mut parts = line.split_whitespace();
        if parts.next()? == "Uid:" {
            parts.next()?.parse::<u32>().ok()
        } else {
            None
        }
    })
}

#[cfg(target_os = "linux")]
fn unix_server_inodes(path: &str) -> Vec<u32> {
    let Ok(text) = fs::read_to_string("/proc/net/unix") else {
        return Vec::new();
    };
    let mut inodes = Vec::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 8 && cols[7] == path {
            if let Ok(ino) = cols[6].parse::<u32>() {
                inodes.push(ino);
            }
        }
    }
    inodes
}

#[cfg(target_os = "linux")]
fn unix_peer_clients(server_inodes: &HashSet<u32>) -> Vec<(u32, Option<u32>)> {
    use std::mem::size_of;

    const NETLINK_SOCK_DIAG: i32 = 4;
    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const NLM_F_REQUEST: u16 = 0x01;
    const NLM_F_DUMP: u16 = 0x300;
    const NLMSG_DONE: u16 = 3;
    const NLMSG_ERROR: u16 = 2;
    const UNIX_DIAG_PEER: u16 = 2;
    const UNIX_DIAG_UID: u16 = 7;

    #[repr(C)]
    struct NlAddr {
        nl_family: u16,
        nl_pad: u16,
        nl_pid: u32,
        nl_groups: u32,
    }
    #[repr(C)]
    struct NlMsgHdr {
        nlmsg_len: u32,
        nlmsg_type: u16,
        nlmsg_flags: u16,
        nlmsg_seq: u32,
        nlmsg_pid: u32,
    }
    #[repr(C)]
    struct UnixDiagReq {
        sdiag_family: u8,
        sdiag_protocol: u8,
        pad: u16,
        udiag_states: u32,
        udiag_ino: u32,
        udiag_show: u32,
        udiag_cookie: [u32; 2],
    }
    #[repr(C)]
    struct DiagDumpReq {
        nlh: NlMsgHdr,
        req: UnixDiagReq,
    }

    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            NETLINK_SOCK_DIAG,
        )
    };
    if fd < 0 {
        return Vec::new();
    }
    let tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 300_000,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    let req = DiagDumpReq {
        nlh: NlMsgHdr {
            nlmsg_len: size_of::<DiagDumpReq>() as u32,
            nlmsg_type: SOCK_DIAG_BY_FAMILY,
            nlmsg_flags: NLM_F_REQUEST | NLM_F_DUMP,
            nlmsg_seq: 1,
            nlmsg_pid: 0,
        },
        req: UnixDiagReq {
            sdiag_family: libc::AF_UNIX as u8,
            sdiag_protocol: 0,
            pad: 0,
            udiag_states: u32::MAX,
            udiag_ino: 0,
            udiag_show: 0x04, // UDIAG_SHOW_PEER
            udiag_cookie: [0, 0],
        },
    };
    let kernel = NlAddr {
        nl_family: libc::AF_NETLINK as u16,
        nl_pad: 0,
        nl_pid: 0,
        nl_groups: 0,
    };
    let sent = unsafe {
        libc::sendto(
            fd,
            &req as *const _ as *const libc::c_void,
            size_of::<DiagDumpReq>(),
            0,
            &kernel as *const _ as *const libc::sockaddr,
            size_of::<NlAddr>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        unsafe { libc::close(fd) };
        return Vec::new();
    }

    let mut clients = Vec::new();
    let mut buf = vec![0u8; 65536];
    'recv: loop {
        let n = unsafe {
            libc::recv(
                fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
            )
        };
        if n <= 0 {
            break;
        }
        let n = n as usize;
        let mut offset = 0usize;
        while offset + 16 <= n {
            let msg_len = u32::from_ne_bytes(buf[offset..offset + 4].try_into().unwrap()) as usize;
            let msg_type = u16::from_ne_bytes(buf[offset + 4..offset + 6].try_into().unwrap());
            if msg_len < 16 || offset + msg_len > n {
                break;
            }
            if msg_type == NLMSG_DONE {
                break 'recv;
            }
            if msg_type == NLMSG_ERROR {
                break 'recv;
            }
            let payload = &buf[offset + 16..offset + msg_len];
            if payload.len() >= 16 {
                let ino = u32::from_ne_bytes(payload[4..8].try_into().unwrap());
                let mut peer = None;
                let mut uid = None;
                let mut attr_off = 16usize;
                while attr_off + 4 <= payload.len() {
                    let rta_len = u16::from_ne_bytes(
                        payload[attr_off..attr_off + 2].try_into().unwrap(),
                    ) as usize;
                    let rta_type = u16::from_ne_bytes(
                        payload[attr_off + 2..attr_off + 4].try_into().unwrap(),
                    ) & 0x3fff;
                    if rta_len < 4 || attr_off + rta_len > payload.len() {
                        break;
                    }
                    if rta_len >= 8 {
                        let value = u32::from_ne_bytes(
                            payload[attr_off + 4..attr_off + 8].try_into().unwrap(),
                        );
                        if rta_type == UNIX_DIAG_PEER {
                            peer = Some(value);
                        } else if rta_type == UNIX_DIAG_UID {
                            uid = Some(value);
                        }
                    }
                    attr_off += (rta_len + 3) & !3;
                }
                if let Some(peer_ino) = peer {
                    if server_inodes.contains(&peer_ino) && !server_inodes.contains(&ino) {
                        clients.push((ino, uid));
                    }
                }
            }
            offset += (msg_len + 3) & !3;
        }
    }
    unsafe { libc::close(fd) };
    clients
}

fn find_pid_for_inode(inode: &str) -> Option<u32> {
    let needle = format!("socket:[{inode}]");
    let entries = fs::read_dir("/proc").ok()?;
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
        for fd in fds.flatten() {
            let Ok(target) = fs::read_link(fd.path()) else { continue };
            if target.to_string_lossy() == needle {
                return Some(pid);
            }
        }
    }
    None
}

fn process_info(pid: u32, uid: Option<u32>) -> SocketApp {
    let comm = fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let exe_name = fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
        .map(|s| s.trim_end_matches(" (deleted)").to_string())
        .filter(|s| !s.is_empty());
    let name = exe_name
        .or_else(|| if comm.is_empty() { None } else { Some(comm) })
        .unwrap_or_else(|| {
            uid.map(|u| format!("uid {u}"))
                .unwrap_or_else(|| "Unknown app".to_string())
        });
    SocketApp {
        uid,
        pid: Some(pid),
        name,
    }
}

fn parse_proc_ip(hex: &str, v6: bool) -> Option<IpAddr> {
    if v6 {
        if hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let chunk = u32::from_str_radix(&hex[i * 8..(i + 1) * 8], 16).ok()?;
            bytes[i * 4..i * 4 + 4].copy_from_slice(&chunk.to_le_bytes());
        }
        Some(IpAddr::V6(Ipv6Addr::from(bytes)))
    } else {
        if hex.len() != 8 {
            return None;
        }
        let value = u32::from_str_radix(hex, 16).ok()?;
        Some(IpAddr::V4(Ipv4Addr::from(value.to_le_bytes())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_v4_and_v6_addresses() {
        assert_eq!(
            parse_proc_ip("0100007F", false),
            Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
        );
        assert_eq!(
            parse_proc_ip("3500007F", false),
            Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53)))
        );
        assert_eq!(
            parse_proc_ip("00000000000000000000000001000000", true),
            Some(IpAddr::V6(Ipv6Addr::LOCALHOST))
        );
        assert_eq!(parse_proc_ip("bad", false), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn attributes_own_udp_socket_to_current_process() {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        let app = app_for_client(&addr.to_string()).expect("own socket should be attributable");
        assert!(app.pid.is_some());
        assert!(!app.name.is_empty());
        drop(sock);
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn netlink_finds_unix_peer_client() {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;
        let (server, client) = UnixStream::pair().unwrap();
        let inode = |s: &UnixStream| -> u32 {
            let target = fs::read_link(format!("/proc/self/fd/{}", s.as_raw_fd())).unwrap();
            let text = target.to_string_lossy().to_string();
            text.strip_prefix("socket:[")
                .and_then(|v| v.strip_suffix(']'))
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap()
        };
        let server_ino = inode(&server);
        let client_ino = inode(&client);
        let servers: HashSet<u32> = [server_ino].into_iter().collect();
        let peers = unix_peer_clients(&servers);
        assert!(
            peers.iter().any(|(ino, _)| *ino == client_ino),
            "client {client_ino} not found among peers {peers:?} of server {server_ino}"
        );
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn netlink_finds_unix_listener_client_by_path() {
        use std::os::unix::net::{UnixListener, UnixStream};
        let dir = std::env::temp_dir().join(format!(
            "bahurupa-procfs-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("resolve.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let _client = UnixStream::connect(&path).unwrap();
        let (_server, _) = listener.accept().unwrap();
        let app = varlink_client_for_path(&path.to_string_lossy())
            .expect("unix socket client should be attributable");
        assert_eq!(app.pid, Some(std::process::id()));
        assert!(!is_stub_resolver(&app.name));
        drop(_client);
        drop(_server);
        drop(listener);
        let _ = fs::remove_dir_all(&dir);
    }
}
