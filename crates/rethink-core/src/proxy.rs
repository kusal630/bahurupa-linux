//! Transparent TCP proxy: nat-REDIRECT'd sockets -> HTTP CONNECT / SOCKS5.
//!
//! Supports plain `http` / `socks5` proxies and TLS-wrapped `https` /
//! `socks5s` proxies (useful on networks that only allow TLS-looking traffic
//! on port 443). UDP/QUIC is not proxied; LAN destinations and SNI-matched
//! bypass domains go direct.

use crate::activity::Activity;
use crate::blocklists::BlocklistManager;
use crate::config::{ConfigStore, ProxyProfile};
use crate::firewall::is_lan_ip;
use crate::http_client;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
const SO_ORIGINAL_DST: i32 = 80;

pub fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn is_timeout_err(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::Interrupted
    )
}

pub fn original_dst(stream: &TcpStream) -> Result<(String, u16), String> {
    #[cfg(target_os = "linux")]
    {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    let mut raw = [0u8; 28];
    let mut len = 16u32;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            raw.as_mut_ptr() as *mut libc::c_void,
            &mut len as *mut u32,
        )
    };
    if rc == 0 && len >= 8 {
        let port = u16::from_be_bytes([raw[2], raw[3]]);
        let ip = Ipv4Addr::new(raw[4], raw[5], raw[6], raw[7]);
        return Ok((ip.to_string(), port));
    }
    let mut raw6 = [0u8; 28];
    let mut len6 = 28u32;
    let rc6 = unsafe {
        libc::getsockopt(
            fd,
            41, // SOL_IPV6
            SO_ORIGINAL_DST,
            raw6.as_mut_ptr() as *mut libc::c_void,
            &mut len6 as *mut u32,
        )
    };
    if rc6 == 0 && len6 >= 24 {
        let port = u16::from_be_bytes([raw6[2], raw6[3]]);
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&raw6[8..24]);
        return Ok((Ipv6Addr::from(bytes).to_string(), port));
    }
    Err("SO_ORIGINAL_DST unavailable (connection was not redirected)".into())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = stream;
        Err("transparent proxy redirection requires Linux iptables; configure a local HTTP/SOCKS proxy instead".into())
    }
}

pub fn peek_sni(head: &[u8]) -> Option<String> {
    if head.len() < 5 || head[0] != 0x16 {
        return None;
    }
    let record_len = u16::from_be_bytes([head[3], head[4]]) as usize;
    let body = &head[5..head.len().min(5 + record_len)];
    if body.is_empty() || body[0] != 0x01 {
        return None;
    }
    let mut pos = 4usize; // handshake type(1)+len(3)
    if pos + 2 + 32 > body.len() {
        return None;
    }
    pos += 2 + 32; // version + random
    let sid_len = *body.get(pos)? as usize;
    pos += 1 + sid_len;
    if pos + 2 > body.len() {
        return None;
    }
    let cipher_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2 + cipher_len;
    let comp_len = *body.get(pos)? as usize;
    pos += 1 + comp_len;
    if pos + 2 > body.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let end = (pos + ext_total).min(body.len());
    while pos + 4 <= end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if ext_type == 0 {
            if pos + 2 > body.len() {
                return None;
            }
            let list_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
            let mut p = pos + 2;
            let limit = (p + list_len).min(body.len());
            while p + 3 <= limit {
                let name_type = body[p];
                let name_len = u16::from_be_bytes([body[p + 1], body[p + 2]]) as usize;
                p += 3;
                if p + name_len > body.len() {
                    return None;
                }
                if name_type == 0 {
                    return Some(String::from_utf8_lossy(&body[p..p + name_len]).to_ascii_lowercase());
                }
                p += name_len;
            }
            return None;
        }
        pos += ext_len;
    }
    None
}

pub fn domain_matches(hostname: &str, patterns: &[String]) -> bool {
    let host = hostname.to_ascii_lowercase();
    let host = host.trim_start_matches('.');
    for pattern in patterns {
        let p = pattern.trim().to_ascii_lowercase();
        let p = p.trim_start_matches("*.").trim_start_matches('.');
        if !p.is_empty() && (host == p || host.ends_with(&format!(".{p}"))) {
            return true;
        }
    }
    false
}

pub trait ReadWrite: Read + Write + Send {}
impl<T: Read + Write + Send> ReadWrite for T {}

struct TlsBridge {
    inner: Mutex<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>,
}

impl TlsBridge {
    fn new(stream: rustls::StreamOwned<rustls::ClientConnection, TcpStream>) -> Arc<Self> {
        // Short read timeout lets the shared read/write mutex stay responsive.
        let _ = stream.sock.set_read_timeout(Some(Duration::from_millis(60)));
        let _ = stream.sock.set_write_timeout(Some(Duration::from_secs(20)));
        Arc::new(Self { inner: Mutex::new(stream) })
    }
}

#[derive(Clone)]
pub struct TlsStream(Arc<TlsBridge>);

impl Read for TlsStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut guard = self.0.inner.lock().unwrap();
        match guard.read(buf) {
            Ok(n) => Ok(n),
            Err(e) if is_timeout_err(&e) => Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "tls read timeout")),
            Err(e) => Err(e),
        }
    }
}

impl Write for TlsStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        loop {
            let mut guard = self.0.inner.lock().unwrap();
            match guard.write(buf) {
                Ok(n) => return Ok(n),
                Err(e) if is_timeout_err(&e) => {
                    drop(guard);
                    thread::sleep(Duration::from_millis(2));
                }
                Err(e) => return Err(e),
            }
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        let mut guard = self.0.inner.lock().unwrap();
        guard.flush()
    }
}

fn handshake_io_error(what: &str, err: &std::io::Error) -> String {
    if is_timeout_err(err) {
        format!("{what}: timed out (proxy or exit unreachable/blocked)")
    } else {
        format!("{what}: {err}")
    }
}

/// True when a proxy/dial error means the proxy or its upstream tunnel could
/// not be reached or did not complete the handshake, as opposed to an HTTP
/// response from an IP-echo service or a rejected proxy login. Rotation uses
/// this to stop retrying more profiles that share the same dead endpoint.
pub fn is_transport_proxy_error(err: &str) -> bool {
    let e = err.to_ascii_lowercase();
    if e.contains("socks5 auth failed")
        || e.contains("socks5 method rejected")
        || e.contains("proxy refused connect (407)")
    {
        return false;
    }
    [
        "connect ",
        "connection refused",
        "connection reset",
        "connection timed out",
        "timed out",
        "timeout",
        "proxy write",
        "proxy read",
        "proxy closed",
        "through proxy",
        "socks5 greeting",
        "socks5 auth write",
        "socks5 auth reply",
        "socks5 connect write",
        "socks5 connect reply",
        "socks5 connect failed",
        "tls handshake",
        "tls connect",
        "unexpected eof",
        "broken pipe",
    ]
    .iter()
    .any(|p| e.contains(p))
        || e.starts_with("proxy ")
}

pub fn http_handshake(stream: &mut dyn ReadWrite, ip: &str, port: u16, username: &str, password: &str) -> Result<(), String> {
    let mut lines = vec![format!("CONNECT {ip}:{port} HTTP/1.1"), format!("Host: {ip}:{port}")];
    if !username.is_empty() {
        let token = base64_encode(format!("{username}:{password}").as_bytes());
        lines.push(format!("Proxy-Authorization: Basic {token}"));
    }
    let req = format!("{}\r\n\r\n", lines.join("\r\n"));
    stream.write_all(req.as_bytes()).map_err(|e| format!("proxy write: {e}"))?;
    let mut response = Vec::new();
    let mut buf = [0u8; 1024];
    while !response.windows(4).any(|w| w == b"\r\n\r\n") && response.len() < 16384 {
        let n = stream
            .read(&mut buf)
            .map_err(|e| handshake_io_error("proxy read", &e))?;
        if n == 0 {
            return Err("proxy closed during CONNECT".into());
        }
        response.extend_from_slice(&buf[..n]);
    }
    let text = String::from_utf8_lossy(&response);
    let status = text.split_whitespace().nth(1).unwrap_or("?");
    if status != "200" {
        return Err(format!("proxy refused CONNECT ({status})"));
    }
    Ok(())
}

pub fn socks5_handshake(stream: &mut dyn ReadWrite, ip: &str, port: u16, username: &str, password: &str) -> Result<(), String> {
    let methods: Vec<u8> = if username.is_empty() {
        vec![0x05, 0x01, 0x00]
    } else {
        vec![0x05, 0x02, 0x00, 0x02]
    };
    stream.write_all(&methods).map_err(|e| format!("socks5 write: {e}"))?;
    let mut choice = [0u8; 2];
    stream
        .read_exact(&mut choice)
        .map_err(|e| handshake_io_error("socks5 greeting", &e))?;
    if choice[0] != 5 {
        return Err("bad SOCKS5 greeting".into());
    }
    if choice[1] == 2 {
        let mut auth = vec![0x01];
        auth.push(username.len() as u8);
        auth.extend_from_slice(username.as_bytes());
        auth.push(password.len() as u8);
        auth.extend_from_slice(password.as_bytes());
        stream.write_all(&auth).map_err(|e| format!("socks5 auth write: {e}"))?;
        let mut reply = [0u8; 2];
        stream
            .read_exact(&mut reply)
            .map_err(|e| handshake_io_error("socks5 auth reply", &e))?;
        if reply[1] != 0 {
            return Err("SOCKS5 auth failed".into());
        }
    } else if choice[1] != 0 {
        return Err("SOCKS5 method rejected".into());
    }
    let mut req = vec![0x05, 0x01, 0x00];
    if let Ok(v4) = ip.parse::<Ipv4Addr>() {
        req.push(0x01);
        req.extend_from_slice(&v4.octets());
    } else if let Ok(v6) = ip.parse::<Ipv6Addr>() {
        req.push(0x04);
        req.extend_from_slice(&v6.octets());
    } else {
        req.push(0x03);
        req.push(ip.len() as u8);
        req.extend_from_slice(ip.as_bytes());
    }
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).map_err(|e| format!("socks5 connect write: {e}"))?;
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .map_err(|e| handshake_io_error("socks5 connect reply", &e))?;
    if head[0] != 5 || head[1] != 0 {
        return Err(format!("SOCKS5 connect failed (code {})", head[1]));
    }
    let skip = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .map_err(|e| handshake_io_error("socks5 connect reply", &e))?;
            len[0] as usize + 2
        }
        _ => 0,
    };
    if skip > 0 {
        let mut rest = vec![0u8; skip];
        stream
            .read_exact(&mut rest)
            .map_err(|e| handshake_io_error("socks5 connect reply", &e))?;
    }
    Ok(())
}

fn connect_addr(ip: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let addr: SocketAddr = match ip.parse::<IpAddr>() {
        Ok(a) => SocketAddr::new(a, port),
        Err(_) => http_client::resolve_host(ip, port)?
            .into_iter()
            .next()
            .ok_or_else(|| format!("resolve {ip}: no address"))?,
    };
    let stream = TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("connect {addr}: {e}"))?;
    // Honour the caller's deadline for the proxy handshake as well: a proxy
    // that accepts TCP but never answers must not block for 20 s.
    let io_timeout = timeout.max(Duration::from_millis(500));
    let _ = stream.set_read_timeout(Some(io_timeout));
    let _ = stream.set_write_timeout(Some(io_timeout));
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Upstream stream that can be split into independent read and write handles
/// for the two relay directions. TLS sessions share the underlying rustls
/// connection behind a short-timeout mutex so both directions make progress.
pub enum UpstreamStream {
    Plain(TcpStream),
    Tls(TlsStream),
}

impl UpstreamStream {
    pub fn into_split(self) -> Result<(Box<dyn ReadWrite>, Box<dyn ReadWrite>), String> {
        match self {
            UpstreamStream::Plain(stream) => {
                let reader = stream.try_clone().map_err(|e| format!("clone upstream: {e}"))?;
                let writer = stream.try_clone().map_err(|e| format!("clone upstream: {e}"))?;
                let _ = reader.set_read_timeout(Some(Duration::from_millis(120)));
                let _ = writer.set_write_timeout(Some(Duration::from_secs(20)));
                Ok((Box::new(reader), Box::new(writer)))
            }
            UpstreamStream::Tls(stream) => Ok((Box::new(stream.clone()), Box::new(stream))),
        }
    }
}

pub fn dial_via_proxy(
    kind: &str,
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    target_ip: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<UpstreamStream, String> {
    if host.is_empty() || port == 0 {
        return Err("proxy is enabled but host/port is not set".into());
    }
    let tls_wrapped = matches!(kind, "https" | "socks5s");
    let socks = matches!(kind, "socks5" | "socks5s");
    if tls_wrapped {
        let mut stream = http_client::tls_connect(host, port, timeout)?;
        if socks {
            socks5_handshake(&mut stream, target_ip, target_port, username, password)?;
        } else {
            http_handshake(&mut stream, target_ip, target_port, username, password)?;
        }
        return Ok(UpstreamStream::Tls(TlsStream(TlsBridge::new(stream))));
    }
    let mut stream = connect_addr(host, port, timeout)?;
    if socks {
        socks5_handshake(&mut stream, target_ip, target_port, username, password)?;
    } else {
        http_handshake(&mut stream, target_ip, target_port, username, password)?;
    }
    Ok(UpstreamStream::Plain(stream))
}

/// True when `ip` is a globally routable address that a public IP echo service
/// could plausibly report. Private, loopback, link-local, CGNAT, documentation,
/// benchmark and reserved ranges are rejected so a misconfigured proxy or a
/// captive portal page cannot masquerade as the real exit address.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            // IPv4-mapped/compatible forms never appear here (they parse as V6).
            let o = v4.octets();
            !(v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (o[0] == 100 && (64..=127).contains(&o[1])) // 100.64.0.0/10 CGNAT
                || o[0] == 0 // 0.0.0.0/8 "this network"
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF
                || (o[0] == 192 && o[1] == 0 && o[2] == 2) // 192.0.2.0/24 TEST-NET-1
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmark
                || (o[0] == 198 && o[1] == 51 && o[2] == 100) // 198.51.100.0/24 TEST-NET-2
                || (o[0] == 203 && o[1] == 0 && o[2] == 113) // 203.0.113.0/24 TEST-NET-3
                || o[0] >= 240) // 240.0.0.0/4 reserved (incl. broadcast)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(v4));
            }
            let seg = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
                || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 link local
                || (seg[0] == 0x2001 && seg[1] == 0x0db8)) // 2001:db8::/32 documentation
        }
    }
}

/// Extract a public IP address from the small text/JSON/HTML bodies returned
/// by public IP echo services.
pub fn parse_public_ip(text: &str) -> Option<String> {
    for token in text.split(|c: char| {
        c.is_whitespace() || matches!(c, '<' | '>' | '{' | '}' | '"' | ',' | ';' | '=' | '\'')
    }) {
        let t = token.trim_matches(|c: char| {
            !(c.is_ascii_hexdigit() || c == '.' || c == ':' || c == '[' || c == ']')
        });
        let t = t.trim_matches(['[', ']']);
        if t.is_empty() {
            continue;
        }
        let Ok(ip) = t.parse::<IpAddr>() else { continue };
        if is_public_ip(ip) {
            return Some(ip.to_string());
        }
    }
    None
}

fn http_get_via_tunnel(
    kind: &str,
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    target_host: &str,
    target_port: u16,
    path: &str,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    let upstream = dial_via_proxy(
        kind,
        host,
        port,
        username,
        password,
        target_host,
        target_port,
        timeout,
    )?;
    let read_timeout = Duration::from_millis(200).min(timeout);
    if let UpstreamStream::Plain(stream) = &upstream {
        let _ = stream.set_read_timeout(Some(read_timeout));
        let _ = stream.set_write_timeout(Some(timeout));
    }
    let (mut reader, mut writer) = upstream.into_split()?;
    let request = format!(
        "GET {path} HTTP/1.0\r\nHost: {target_host}\r\nUser-Agent: rethinkd-public-ip\r\nAccept: text/plain, application/json\r\nConnection: close\r\n\r\n"
    );
    writer
        .write_all(request.as_bytes())
        .map_err(|e| format!("write HTTP request through proxy: {e}"))?;
    let _ = writer.flush();
    let deadline = Instant::now() + timeout;
    let mut raw = Vec::new();
    let mut buf = [0u8; 2048];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > 32 * 1024 {
                    break;
                }
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&raw[..pos]).to_ascii_lowercase();
                    if let Some(cl) = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                    {
                        if raw.len() >= pos + 4 + cl {
                            break;
                        }
                    }
                }
            }
            Err(e) if is_timeout_err(&e) => {
                if Instant::now() >= deadline {
                    break;
                }
            }
            Err(e) => {
                if raw.is_empty() {
                    return Err(format!("read HTTP response through proxy: {e}"));
                }
                break;
            }
        }
        if Instant::now() >= deadline {
            break;
        }
    }
    if raw.is_empty() {
        return Err(format!("no response from {target_host} through proxy"));
    }
    let resp = http_client::parse_response(&raw)?;
    if !(200..300).contains(&resp.status) {
        return Err(format!("HTTP {} from {target_host}{path}", resp.status));
    }
    Ok(resp.body)
}

/// Probe the computer's public IP directly (outside the proxy).
pub fn fetch_public_ip_direct(timeout: Duration) -> Result<String, String> {
    const URLS: &[&str] = &[
        "https://api.ipify.org",
        "https://checkip.amazonaws.com",
        "https://icanhazip.com",
        "https://ifconfig.me/ip",
    ];
    let deadline = Instant::now() + timeout;
    let mut errors = Vec::new();
    for url in URLS {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining < Duration::from_millis(250) {
            break;
        }
        let attempt = remaining.min(Duration::from_secs(4));
        match http_client::request(
            "GET",
            url,
            &[("User-Agent", "rethinkd-public-ip")],
            None,
            attempt,
            4096,
        ) {
            Ok(resp) if (200..300).contains(&resp.status) => {
                let text = String::from_utf8_lossy(&resp.body);
                if let Some(ip) = parse_public_ip(&text) {
                    return Ok(ip);
                }
                errors.push(format!("{url}: no IP in response"));
            }
            Ok(resp) => errors.push(format!("{url}: HTTP {}", resp.status)),
            Err(e) => errors.push(format!("{url}: {e}")),
        }
    }
    Err(format!(
        "could not detect public IP directly ({})",
        if errors.is_empty() { "timeout".into() } else { errors.join("; ") }
    ))
}

/// Probe the public IP seen by the internet when exiting through the given
/// upstream proxy. Works for plain and TLS-wrapped HTTP/SOCKS5 proxies.
pub fn fetch_public_ip_via_proxy(
    kind: &str,
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    timeout: Duration,
) -> Result<String, String> {
    const PROBES: &[(&str, u16, &str)] = &[
        ("api.ipify.org", 80, "/"),
        ("icanhazip.com", 80, "/"),
        ("ifconfig.me", 80, "/ip"),
        ("checkip.amazonaws.com", 80, "/"),
    ];
    if host.is_empty() || port == 0 {
        return Err("proxy needs host and port".into());
    }
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false);
    let deadline = Instant::now() + timeout;
    let mut errors = Vec::new();
    for (target, target_port, path) in PROBES {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining < Duration::from_millis(250) {
            break;
        }
        // A local SOCKS5 endpoint such as Tor can take several seconds to
        // build a fresh circuit; do not cut its handshake off at the 4 s cap
        // meant for remote/blocked WARP endpoints. Callers already bound
        // loopback probes with a longer overall budget.
        let attempt = if loopback {
            remaining
        } else {
            remaining.min(Duration::from_secs(4))
        };
        match http_get_via_tunnel(
            kind,
            host,
            port,
            username,
            password,
            target,
            *target_port,
            path,
            attempt,
        ) {
            Ok(body) => {
                let text = String::from_utf8_lossy(&body);
                if let Some(ip) = parse_public_ip(&text) {
                    return Ok(ip);
                }
                errors.push(format!("{target}: no IP in response"));
            }
            Err(err) => {
                let proxy_unreachable = is_transport_proxy_error(&err);
                errors.push(format!("{target}: {err}"));
                if proxy_unreachable {
                    break;
                }
            }
        }
    }
    Err(format!(
        "public IP check failed via {kind}://{host}:{port}: {}",
        if errors.is_empty() {
            "timeout".into()
        } else {
            errors.join("; ")
        }
    ))
}

/// Establish a tunnel through a proxy, optionally exchange a small HTTP probe,
/// and report how long the handshake took. Used by `/api/proxy/test` and the UI.
pub fn verify_tunnel(
    kind: &str,
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<(u64, String), String> {
    let started = Instant::now();
    let upstream = dial_via_proxy(
        kind,
        host,
        port,
        username,
        password,
        target_host,
        target_port,
        timeout,
    )?;
    let (mut reader, mut writer) = upstream.into_split()?;
    let elapsed_ms = started.elapsed().as_millis() as u64;
    // For TLS ports only the proxy handshake is verified (sending plaintext HTTP
    // into a TLS endpoint would just reset the connection). For everything else
    // send a tiny probe and wait briefly for any reply.
    if target_port == 443 || target_port == 8443 {
        return Ok((
            elapsed_ms,
            format!("tunnel established in {elapsed_ms} ms (CONNECT/SOCKS5 handshake ok)"),
        ));
    }
    let request = format!(
        "HEAD / HTTP/1.0\r\nHost: {target_host}\r\nUser-Agent: rethinkd-proxy-test\r\n\r\n"
    );
    if let Err(err) = writer.write_all(request.as_bytes()) {
        return Err(format!("tunnel write failed: {err}"));
    }
    let _ = writer.flush();
    let deadline = Instant::now() + Duration::from_millis(1500).min(timeout);
    let mut buf = [0u8; 512];
    let mut received = 0usize;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                received += n;
                break;
            }
            Err(e) if is_timeout_err(&e) => {
                if Instant::now() >= deadline {
                    break;
                }
            }
            Err(e) => {
                // A proxy can accept the tunnel and the target still close it.
                if received > 0 {
                    break;
                }
                return Err(format!("tunnel read failed: {e}"));
            }
        }
    }
    let total_ms = started.elapsed().as_millis() as u64;
    if received > 0 {
        Ok((
            total_ms,
            format!("tunnel verified in {total_ms} ms ({received} bytes echoed through proxy)"),
        ))
    } else {
        Ok((
            total_ms,
            format!("tunnel established in {total_ms} ms (no reply data within timeout)"),
        ))
    }
}

fn percent_decode_plain(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let mut values = Vec::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_ascii_whitespace() {
            continue;
        }
        let v = match ch {
            'A'..='Z' => ch as u8 - b'A',
            'a'..='z' => ch as u8 - b'a' + 26,
            '0'..='9' => ch as u8 - b'0' + 52,
            '+' | '-' => 62,
            '/' | '_' => 63,
            '=' => 64,
            _ => return None,
        };
        values.push(v);
    }
    while values.last() == Some(&64) {
        values.pop();
    }
    if values.is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::with_capacity(values.len() * 3 / 4);
    let mut i = 0;
    while i < values.len() {
        let a = values[i] as u32;
        let b = *values.get(i + 1)? as u32;
        let c = values.get(i + 2).copied().unwrap_or(64) as u32;
        let d = values.get(i + 3).copied().unwrap_or(64) as u32;
        if i + 1 >= values.len() {
            return None;
        }
        out.push(((a << 2) | (b >> 4)) as u8);
        if i + 2 < values.len() {
            out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
        }
        if i + 3 < values.len() {
            out.push((((c & 0x03) << 6) | (d & 0x3f)) as u8);
        }
        i += 4;
    }
    Some(out)
}

fn normalise_proxy_kind(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "http" => Some("http"),
        "https" | "http+tls" | "http-tls" => Some("https"),
        "socks5" | "socks5h" | "socks" => Some("socks5"),
        "socks5s" | "socks5+tls" | "socks5-tls" => Some("socks5s"),
        _ => None,
    }
}

fn make_profile(
    kind: &str,
    host: &str,
    port: u16,
    username: String,
    password: String,
    name: String,
) -> Option<ProxyProfile> {
    let host = host.trim().trim_matches(['[', ']']).to_string();
    if host.is_empty() || host.chars().any(|c| c.is_whitespace()) || port == 0 {
        return None;
    }
    let kind = normalise_proxy_kind(kind)?;
    let name = if name.trim().is_empty() {
        format!("{kind}://{host}:{port}")
    } else {
        name.trim().to_string()
    };
    Some(ProxyProfile {
        name,
        kind: kind.to_string(),
        host,
        port,
        username,
        password,
        bypass_lan: true,
        bypass_domains: Vec::new(),
        wireguard: false,
        wg_id: String::new(),
        country: String::new(),
    })
}

fn parse_proxy_token(token: &str) -> Option<ProxyProfile> {
    let mut tok = token.trim();
    if tok.is_empty() || tok.starts_with('#') || tok.starts_with("//") {
        return None;
    }
    let mut name = String::new();
    if let Some((left, frag)) = tok.rsplit_once('#') {
        if !frag.is_empty() && !frag.contains('/') {
            name = percent_decode_plain(frag);
            tok = left;
        }
    }
    let (kind_hint, rest) = if let Some((scheme, rest)) = tok.split_once("://") {
        let kind = normalise_proxy_kind(scheme)?;
        (kind, rest)
    } else {
        ("http", tok)
    };
    let rest = rest.split(['/', '?']).next().unwrap_or(rest);
    let (auth, hostport) = match rest.rsplit_once('@') {
        Some((a, h)) => (Some(a), h),
        None => (None, rest),
    };
    let (host, port_str) = if let Some(stripped) = hostport.strip_prefix('[') {
        let end = stripped.find(']')?;
        let host = &stripped[..end];
        let after = &stripped[end + 1..];
        let port = after.strip_prefix(':')?;
        (host.to_string(), port)
    } else {
        let (h, p) = hostport.rsplit_once(':')?;
        (h.to_string(), p)
    };
    let port: u16 = port_str.trim().parse().ok()?;
    let (username, password) = if let Some(auth) = auth {
        let (u, p) = auth.split_once(':').unwrap_or((auth, ""));
        (percent_decode_plain(u), percent_decode_plain(p))
    } else {
        (String::new(), String::new())
    };
    make_profile(kind_hint, &host, port, username, password, name)
}

fn collect_json_proxies(value: &Value, out: &mut Vec<ProxyProfile>) {
    match value {
        Value::Array(items) => {
            for item in items {
                collect_json_proxies(item, out);
            }
        }
        Value::Object(map) => {
            // A config export wraps the proxy object; a subscription wrapper may
            // hold a proxies/profiles array.
            for key in ["proxies", "profiles"] {
                if let Some(inner) = map.get(key) {
                    collect_json_proxies(inner, out);
                    if map.get("host").is_none() {
                        return;
                    }
                }
            }
            if let Some(inner) = map.get("proxy") {
                if inner.is_object() {
                    collect_json_proxies(inner, out);
                    if map.get("host").is_none() {
                        return;
                    }
                }
            }
            if let Some(url) = map.get("url").or(map.get("uri")).and_then(|v| v.as_str()) {
                if url.contains("://") {
                    for token in url.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
                        if let Some(p) = parse_proxy_token(token) {
                            out.push(p);
                        }
                    }
                }
            }
            let host = map
                .get("host")
                .or(map.get("server"))
                .or(map.get("address"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let port = map
                .get("port")
                .and_then(|v| match v {
                    Value::Number(n) => n.as_u64().map(|x| x as u16),
                    Value::String(s) => s.trim().parse::<u16>().ok(),
                    _ => None,
                })
                .unwrap_or(0);
            let kind = map
                .get("type")
                .or(map.get("kind"))
                .or(map.get("scheme"))
                .or(map.get("protocol"))
                .and_then(|v| v.as_str())
                .unwrap_or("http");
            if host.is_empty() || port == 0 || normalise_proxy_kind(kind).is_none() {
                return;
            }
            let username = map
                .get("username")
                .or(map.get("user"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let password = map
                .get("password")
                .or(map.get("pass"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let name = map
                .get("name")
                .or(map.get("label"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if let Some(profile) = make_profile(kind, host, port, username, password, name) {
                out.push(profile);
            }
        }
        Value::String(text) => {
            for line in text.lines() {
                for token in line.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
                    if token.contains("://") {
                        if let Some(p) = parse_proxy_token(token) {
                            out.push(p);
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

/// Parse a pasted/imported list of upstream proxies.
///
/// Supported inputs: one or more lines of
/// `http|https|socks5|socks5s://[user:pass@]host:port[#name]`,
/// bare `host:port` or `user:pass@host:port`, comma/space/semicolon separated
/// lists, JSON arrays / config-export objects, and base64-wrapped lists.
pub fn parse_proxies(text: &str) -> Vec<ProxyProfile> {
    let cleaned = text.trim_start_matches('\u{feff}').trim();
    if cleaned.is_empty() {
        return Vec::new();
    }
    let mut parsed = Vec::new();
    if cleaned.starts_with('[') || cleaned.starts_with('{') {
        if let Ok(value) = serde_json::from_str::<Value>(cleaned) {
            collect_json_proxies(&value, &mut parsed);
            if !parsed.is_empty() {
                return dedup_profiles(parsed);
            }
        }
    }
    let mut lines: Vec<String> = cleaned
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    // Base64-encoded subscription: single blob without a scheme.
    if lines.len() == 1 && !lines[0].contains("://") && !lines[0].contains(':') {
        if let Some(bytes) = base64_decode(&lines[0]) {
            if let Ok(decoded) = String::from_utf8(bytes) {
                if decoded.contains("://") {
                    lines = decoded
                        .lines()
                        .map(|l| l.trim().to_string())
                        .filter(|l| !l.is_empty())
                        .collect();
                }
            }
        }
    }
    for line in lines {
        let mut line = line.as_str().trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        if let Some(pos) = line.find(" #") {
            line = line[..pos].trim();
        }
        for token in line.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
            if token.is_empty() {
                continue;
            }
            if let Some(profile) = parse_proxy_token(token) {
                parsed.push(profile);
            }
        }
    }
    dedup_profiles(parsed)
}

fn same_proxy(a: &ProxyProfile, b: &ProxyProfile) -> bool {
    a.kind.eq_ignore_ascii_case(&b.kind)
        && a.host.eq_ignore_ascii_case(&b.host)
        && a.port == b.port
        && a.username == b.username
}

fn dedup_profiles(profiles: Vec<ProxyProfile>) -> Vec<ProxyProfile> {
    let mut out: Vec<ProxyProfile> = Vec::new();
    for p in profiles {
        if !out.iter().any(|e| same_proxy(e, &p)) {
            out.push(p);
        }
    }
    out
}

pub fn profiles_contain(profiles: &[ProxyProfile], candidate: &ProxyProfile) -> bool {
    profiles.iter().any(|e| same_proxy(e, candidate))
}

struct Shared {
    stop: AtomicBool,
    active: AtomicU64,
    relayed: AtomicU64,
    bypassed: AtomicU64,
    /// Bumped when the upstream exit changes; active relay pumps compare it
    /// and close so applications reconnect through the new public IP.
    generation: AtomicU64,
    last_error: Mutex<Option<String>>,
    port: Mutex<u16>,
}

pub struct TransparentProxy {
    cfg: Arc<ConfigStore>,
    activity: Arc<Activity>,
    blocklists: Arc<BlocklistManager>,
    shared: Arc<Shared>,
    listener: Mutex<Option<thread::JoinHandle<()>>>,
}

impl TransparentProxy {
    pub fn new(
        cfg: Arc<ConfigStore>,
        activity: Arc<Activity>,
        blocklists: Arc<BlocklistManager>,
    ) -> Self {
        Self {
            cfg,
            activity,
            blocklists,
            shared: Arc::new(Shared {
                stop: AtomicBool::new(false),
                active: AtomicU64::new(0),
                relayed: AtomicU64::new(0),
                bypassed: AtomicU64::new(0),
                generation: AtomicU64::new(0),
                last_error: Mutex::new(None),
                port: Mutex::new(0),
            }),
            listener: Mutex::new(None),
        }
    }

    pub fn start(&self, port: u16) -> Result<(), String> {
        self.stop();
        let listener = std::net::TcpListener::bind(("127.0.0.1", port))
            .map_err(|e| format!("bind proxy 127.0.0.1:{port}: {e}"))?;
        // Blocking accept avoids a polling delay on every proxied connection.
        listener.set_nonblocking(false).map_err(|e| e.to_string())?;
        *self.shared.port.lock().unwrap() = port;
        self.shared.stop.store(false, Ordering::SeqCst);
        let cfg = self.cfg.clone();
        let activity = self.activity.clone();
        let blocklists = self.blocklists.clone();
        let shared = self.shared.clone();
        let handle = thread::spawn(move || {
            while !shared.stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let cfg = cfg.clone();
                        let activity = activity.clone();
                        let blocklists = blocklists.clone();
                        let shared = shared.clone();
                        thread::spawn(move || serve(stream, cfg, activity, blocklists, shared));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        if shared.stop.load(Ordering::SeqCst) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(20));
                    }
                }
            }
        });
        *self.listener.lock().unwrap() = Some(handle);
        Ok(())
    }

    pub fn stop(&self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        // Wake the blocking accept with a throwaway loopback connection.
        let port = *self.shared.port.lock().unwrap();
        if port != 0 {
            let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
            let _ = std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200));
        }
        let handle = self.listener.lock().unwrap().take();
        if let Some(h) = handle {
            let _ = h.join();
        }
        *self.shared.port.lock().unwrap() = 0;
    }

    /// Close active proxied connections so applications re-establish them
    /// through the newly selected exit instead of keeping the old public IP.
    pub fn cut_active_connections(&self) {
        self.shared.generation.fetch_add(1, Ordering::SeqCst);
    }

    pub fn status(&self) -> Value {
        json!({
            "active": self.shared.active.load(Ordering::SeqCst),
            "relayed": self.shared.relayed.load(Ordering::SeqCst),
            "bypassed": self.shared.bypassed.load(Ordering::SeqCst),
            "last_error": self.shared.last_error.lock().unwrap().clone(),
            "port": *self.shared.port.lock().unwrap()
        })
    }
}

fn peek_head(stream: &TcpStream) -> Vec<u8> {
    let mut buf = vec![0u8; 2048];
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let n = unsafe {
            libc::recv(
                stream.as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                libc::MSG_PEEK,
            )
        };
        if n > 0 {
            buf.truncate(n as usize);
            return buf;
        }
        return Vec::new();
    }
    #[cfg(not(unix))]
    {
        // Non-Unix: connected sockets are blocking; reading a small head is
        // only used for SNI hints and will not be reached without Linux redirect.
        use std::net::TcpStream as _S;
        let mut s = stream;
        match s.read(&mut buf) {
            Ok(n) if n > 0 => {
                buf.truncate(n);
                buf
            }
            _ => Vec::new(),
        }
    }
}

/// Best-effort Host header from a plain HTTP request head (for blocklist
/// enforcement on cleartext HTTP when DNS was bypassed by an app).
pub fn peek_http_host(head: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let first = lines.next()?;
    if !(first.starts_with("GET ")
        || first.starts_with("POST ")
        || first.starts_with("HEAD ")
        || first.starts_with("PUT ")
        || first.starts_with("DELETE ")
        || first.starts_with("OPTIONS ")
        || first.starts_with("PATCH "))
    {
        return None;
    }
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                let host = v.trim();
                let host = host.strip_prefix('[').and_then(|h| h.split(']').next()).unwrap_or(host);
                let host = host.split(':').next().unwrap_or(host).trim_end_matches('.').to_ascii_lowercase();
                if !host.is_empty() {
                    return Some(host);
                }
            }
        }
    }
    None
}

fn serve(
    client: TcpStream,
    cfg: Arc<ConfigStore>,
    activity: Arc<Activity>,
    blocklists: Arc<BlocklistManager>,
    shared: Arc<Shared>,
) {
    let generation = shared.generation.load(Ordering::SeqCst);
    let _ = client.set_read_timeout(Some(Duration::from_secs(20)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(20)));
    let peer = client.peer_addr().ok().map(|a| a.to_string());
    let result = (|| -> Result<(), String> {
        let (dst_ip, dst_port) = original_dst(&client)?;
        let head = peek_head(&client);
        let sni = peek_sni(&head);
        let conf = cfg.snapshot();
        // Enforce the enabled DNS blocklists against the TLS SNI / HTTP Host as
        // well, so apps using their own DoH resolver (or hard-coded IPs) cannot
        // fetch blocklisted adult/ads/malware domains while bypass/proxy is on.
        if conf.protected {
            if let Some(host) = sni.clone().or_else(|| peek_http_host(&head)) {
                let source = peer
                    .as_deref()
                    .and_then(crate::procfs::app_for_tcp_client);
                let app = source.as_ref().map(|a| a.name.as_str());
                let uid = source.as_ref().and_then(|a| a.uid);
                // Global allow rules always win over blocklists and firewall
                // block rules. Otherwise custom allow/block domain rules are
                // evaluated before the shared blocklists.
                let rule = if blocklists.is_allowed(&host) {
                    None
                } else {
                    crate::config::match_domain_firewall_rule(&conf.firewall.rules, &host, uid)
                };
                if let Some(rule) = rule {
                    if rule.action == "allow" {
                        // Explicit allow rule: skip blocklist enforcement.
                    } else {
                        let reason = format!("rule:{}", rule.id);
                        activity.proxy_event_with_reason(
                            &format!("{host} ({reason})"),
                            "blocked",
                            app,
                            uid,
                            Some(&reason),
                        );
                        return Err(format!(
                            "blocked by firewall rule '{}': {host}",
                            rule.name
                        ));
                    }
                } else if let Some(reason) = blocklists.check(&host) {
                    activity.proxy_event_with_app(
                        &format!("{host} ({reason})"),
                        "blocked",
                        app,
                        uid,
                    );
                    return Err(format!("blocked by DNS-list policy: {host} ({reason})"));
                }
            }
        }
        let proxy = conf.proxy;
        let direct = (proxy.bypass_lan && is_lan_ip(&dst_ip))
            || sni
                .as_ref()
                .map(|s| domain_matches(s, &proxy.bypass_domains))
                .unwrap_or(false)
            || !proxy.enabled;
        let upstream = if direct {
            shared.bypassed.fetch_add(1, Ordering::SeqCst);
            UpstreamStream::Plain(connect_addr(&dst_ip, dst_port, Duration::from_secs(15))?)
        } else {
            shared.relayed.fetch_add(1, Ordering::SeqCst);
            activity.proxy_event(&format!("{dst_ip}:{dst_port}"), "relayed");
            dial_via_proxy(
                &proxy.kind,
                &proxy.host,
                proxy.port,
                &proxy.username,
                &proxy.password,
                &dst_ip,
                dst_port,
                Duration::from_secs(15),
            )?
        };
        shared.active.fetch_add(1, Ordering::SeqCst);
        let split = upstream.into_split();
        match split {
            Ok((up_read, up_write)) => relay(client, up_read, up_write, &shared, generation),
            Err(err) => *shared.last_error.lock().unwrap() = Some(err),
        }
        shared.active.fetch_sub(1, Ordering::SeqCst);
        Ok(())
    })();
    if let Err(err) = result {
        *shared.last_error.lock().unwrap() = Some(err.chars().take(200).collect());
    }
}

fn relay(
    client: TcpStream,
    mut up_read: Box<dyn ReadWrite>,
    mut up_write: Box<dyn ReadWrite>,
    shared: &Arc<Shared>,
    generation: u64,
) {
    let Ok(mut client_read) = client.try_clone() else { return };
    let Ok(mut client_write) = client.try_clone() else { return };
    let _ = client_read.set_read_timeout(Some(Duration::from_millis(120)));
    let _ = client_write.set_write_timeout(Some(Duration::from_secs(20)));
    let done = Arc::new(AtomicBool::new(false));
    let done_reader = done.clone();
    let shared_reader = shared.clone();
    let reader = thread::spawn(move || {
        pump(&mut client_read, &mut *up_write, &done_reader, &shared_reader, generation);
    });
    pump(&mut *up_read, &mut client_write, &done, shared, generation);
    let _ = reader.join();
}

fn pump(
    src: &mut dyn Read,
    dst: &mut dyn Write,
    done: &AtomicBool,
    shared: &Shared,
    generation: u64,
) {
    let mut buf = [0u8; 64 * 1024];
    let mut last_active = Instant::now();
    loop {
        if done.load(Ordering::SeqCst) || shared.generation.load(Ordering::SeqCst) != generation {
            break;
        }
        match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                last_active = Instant::now();
                if dst.write_all(&buf[..n]).is_err() {
                    break;
                }
                let _ = dst.flush();
            }
            Err(e) if is_timeout_err(&e) => {
                if last_active.elapsed() > Duration::from_secs(300) {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    done.store(true, Ordering::SeqCst);
    let _ = dst.flush();
}
