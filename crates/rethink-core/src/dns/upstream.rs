//! Upstream resolvers: system, plain UDP/TCP, DNS-over-TLS and DNS-over-HTTPS.
//!
//! DoH and DoT use rustls with the Mozilla root store and bootstrap well-known
//! public resolver hostnames to their anycast IPs, so encrypted DNS still comes
//! up on networks that poison or block local port-53 resolution.

use super::wire;
use crate::http_client;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const UPSTREAM_TYPES: &[&str] = &["system", "plain", "doh", "dot"];

fn parse_resolv(path: &str) -> Vec<String> {
    let mut servers = Vec::new();
    if let Ok(text) = std::fs::read_to_string(path) {
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if let Some(rest) = line.strip_prefix("nameserver") {
                if let Some(addr) = rest.split_whitespace().next() {
                    if !servers.iter().any(|s| s == addr) {
                        servers.push(addr.to_string());
                    }
                }
            }
        }
    }
    servers
}

pub fn system_nameservers() -> Vec<String> {
    let direct = parse_resolv("/etc/resolv.conf");
    let real: Vec<String> = direct.iter().filter(|s| !is_loopback(s)).cloned().collect();
    if !real.is_empty() {
        return real;
    }
    // Standard systemd-resolved hosts only expose the 127.0.0.53 stub in
    // /etc/resolv.conf. Query the real uplinks directly from resolved's
    // generated resolv.conf so the daemon does not depend on the stub (and
    // does not loop if port 53 is hijacked by our own firewall rules).
    let resolved = parse_resolv("/run/systemd/resolve/resolv.conf");
    let real: Vec<String> = resolved.into_iter().filter(|s| !is_loopback(s)).collect();
    if !real.is_empty() {
        return real;
    }
    direct
}

fn is_loopback(host: &str) -> bool {
    host.starts_with("127.") || host == "::1" || host == "0:0:0:0:0:0:0:1" || host == "localhost"
}

fn socket_addr(host: &str, port: u16) -> Result<SocketAddr, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let addrs = http_client::resolve_host(host, port)?;
    addrs.into_iter().next().ok_or_else(|| format!("cannot resolve {host}"))
}

fn udp_exchange(server: &str, port: u16, query: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    let addr = socket_addr(server, port)?;
    let bind: SocketAddr = if addr.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    let sock = UdpSocket::bind(bind).map_err(|e| format!("udp bind: {e}"))?;
    sock.set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    sock.send_to(query, addr).map_err(|e| format!("udp send {addr}: {e}"))?;
    let mut buf = [0u8; 4096];
    for _ in 0..3 {
        match sock.recv_from(&mut buf) {
            Ok((n, _)) if n >= 4 && n >= 2 && buf[..2] == query[..2] => {
                return Ok(buf[..n].to_vec());
            }
            Ok(_) => continue,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Err(format!("timeout from {server}:{port}"));
            }
            Err(e) => return Err(format!("udp recv {server}:{port}: {e}")),
        }
    }
    Err(format!("no matching reply from {server}:{port}"))
}

fn tcp_exchange(host: &str, port: u16, query: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    let addr = socket_addr(host, port)?;
    let mut sock = TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("tcp {addr}: {e}"))?;
    sock.set_read_timeout(Some(timeout)).ok();
    sock.set_write_timeout(Some(timeout)).ok();
    let mut frame = Vec::with_capacity(2 + query.len());
    frame.extend_from_slice(&(query.len() as u16).to_be_bytes());
    frame.extend_from_slice(query);
    sock.write_all(&frame).map_err(|e| format!("tcp write: {e}"))?;
    let mut header = [0u8; 2];
    sock.read_exact(&mut header).map_err(|e| format!("tcp read: {e}"))?;
    let len = u16::from_be_bytes(header) as usize;
    let mut body = vec![0u8; len];
    sock.read_exact(&mut body).map_err(|e| format!("tcp read body: {e}"))?;
    Ok(body)
}

fn dot_exchange(url: &str, query: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    let target = url.strip_prefix("tls://").unwrap_or(url);
    let (host, port) = if let Some(rest) = target.strip_prefix('[') {
        let end = rest.find(']').ok_or_else(|| "bad IPv6 DoT url".to_string())?;
        let host = rest[..end].to_string();
        let port = rest[end + 1..]
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(853);
        (host, port)
    } else if let Some((h, p)) = target.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            (h.to_string(), port)
        } else {
            (target.to_string(), 853)
        }
    } else {
        (target.to_string(), 853)
    };
    let mut stream = http_client::tls_connect(&host, port, timeout)?;
    let mut frame = Vec::with_capacity(2 + query.len());
    frame.extend_from_slice(&(query.len() as u16).to_be_bytes());
    frame.extend_from_slice(query);
    stream.write_all(&frame).map_err(|e| format!("DoT write: {e}"))?;
    stream.flush().ok();
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).map_err(|e| format!("DoT read: {e}"))?;
    let len = u16::from_be_bytes(header) as usize;
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).map_err(|e| format!("DoT read body: {e}"))?;
    Ok(body)
}

pub fn doh_exchange(url: &str, query: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    let resp = http_client::request(
        "POST",
        url,
        &[
            ("Content-Type", "application/dns-message"),
            ("Accept", "application/dns-message"),
            ("User-Agent", "rethinkd/0.2 (rust)"),
        ],
        Some(query),
        timeout,
        128 * 1024,
    )?;
    if resp.status != 200 {
        if resp.status == 505 {
            return Err(format!(
                "DoH HTTP 505 from {url}: server rejected HTTP/1.1 (requires HTTP/2)"
            ));
        }
        return Err(format!("DoH HTTP {} from {url}", resp.status));
    }
    if resp.body.len() < 12 {
        return Err(format!("short DoH reply from {url}"));
    }
    Ok(resp.body)
}

/// Extract the HTTP status code from a `DoH HTTP <code> ...` error string.
pub fn doh_error_status(err: &str) -> Option<u16> {
    let rest = err.strip_prefix("DoH HTTP ")?;
    rest.split_whitespace().next()?.parse::<u16>().ok()
}

/// Map a DoH URL to a DoT fallback endpoint for known encrypted-DNS providers.
///
/// Some resolvers (notably Quad9) reject HTTP/1.1 requests with HTTP 505 even
/// though their DoH endpoint works over HTTP/2. Rather than failing every query
/// forever, `Upstream` falls back to the same provider's DoT endpoint over TLS.
/// Unknown hosts deliberately return `None`: we must not send DNS queries to an
/// arbitrary HTTPS server's port 853.
pub fn fallback_dot_for_doh(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
    let host = if authority.starts_with('[') {
        let end = authority.find(']')?;
        &authority[1..end]
    } else {
        authority.rsplit_once(':').map(|(h, _)| h).unwrap_or(authority)
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let dot_host = match host.as_str() {
        "dns.quad9.net" => "dns.quad9.net",
        "dns.google" => "dns.google",
        "cloudflare-dns.com" => "cloudflare-dns.com",
        "one.one.one.one" => "one.one.one.one",
        "dns.adguard-dns.com" => "dns.adguard-dns.com",
        _ => return None,
    };
    Some(format!("tls://{dot_host}:853"))
}

struct UpstreamState {
    kind: String,
    url: String,
    /// Working DoT fallback discovered after this DoH endpoint returned HTTP 505.
    /// Cleared whenever the configured upstream changes.
    doh_dot_fallback: Option<String>,
}

pub struct Upstream {
    state: Mutex<UpstreamState>,
    timeout: Duration,
}

impl Default for Upstream {
    fn default() -> Self {
        Self::new()
    }
}

impl Upstream {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(UpstreamState {
                kind: "system".into(),
                url: String::new(),
                doh_dot_fallback: None,
            }),
            timeout: Duration::from_secs(5),
        }
    }

    pub fn configure(&self, kind: &str, url: &str) -> Result<(), String> {
        let kind = kind.trim().to_ascii_lowercase();
        if !UPSTREAM_TYPES.contains(&kind.as_str()) {
            return Err(format!("unknown upstream type: {kind}"));
        }
        let url = url.trim().to_string();
        if matches!(kind.as_str(), "doh" | "dot" | "plain") && url.is_empty() {
            return Err(format!("{kind} upstream needs a url"));
        }
        if kind == "doh" && !url.starts_with("https://") {
            return Err("DoH upstream url must start with https://".into());
        }
        if kind == "dot" && !(url.starts_with("tls://") || !url.contains("://")) {
            return Err("DoT upstream url must be tls://host[:port]".into());
        }
        let mut g = self.state.lock().unwrap();
        g.kind = kind;
        g.url = url;
        g.doh_dot_fallback = None;
        Ok(())
    }

    pub fn kind(&self) -> String {
        self.state.lock().unwrap().kind.clone()
    }

    pub fn url(&self) -> String {
        self.state.lock().unwrap().url.clone()
    }

    pub fn endpoint(&self) -> String {
        let g = self.state.lock().unwrap();
        let (kind, url) = (g.kind.clone(), g.url.clone());
        drop(g);
        match kind.as_str() {
            "system" => {
                let servers: Vec<String> = system_nameservers()
                    .into_iter()
                    .filter(|s| !is_loopback(s))
                    .collect();
                if servers.is_empty() {
                    "1.1.1.1, 8.8.8.8".into()
                } else {
                    servers.join(", ")
                }
            }
            "plain" => {
                if url.is_empty() {
                    "system default".into()
                } else {
                    url
                }
            }
            _ => url,
        }
    }

    fn resolve_doh(
        &self,
        url: &str,
        cached_fallback: Option<&str>,
        query: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, String> {
        if let Some(dot) = cached_fallback {
            match dot_exchange(dot, query, timeout) {
                Ok(reply) => return Ok(reply),
                Err(dot_err) => {
                    // Drop the stale fallback so the next query re-evaluates DoH.
                    let mut g = self.state.lock().unwrap();
                    if g.kind == "doh"
                        && g.url == url
                        && g.doh_dot_fallback.as_deref() == Some(dot)
                    {
                        g.doh_dot_fallback = None;
                    }
                    return Err(format!("DoT fallback {dot} for {url} failed: {dot_err}"));
                }
            }
        }
        match doh_exchange(url, query, timeout) {
            Ok(reply) => Ok(reply),
            Err(err) => {
                if doh_error_status(&err) != Some(505) {
                    return Err(err);
                }
                let dot = match fallback_dot_for_doh(url) {
                    Some(dot) => dot,
                    None => return Err(format!("{err}; no known DoT fallback for this DoH host")),
                };
                match dot_exchange(&dot, query, timeout) {
                    Ok(reply) => {
                        let mut g = self.state.lock().unwrap();
                        if g.kind == "doh" && g.url == url {
                            g.doh_dot_fallback = Some(dot);
                        }
                        Ok(reply)
                    }
                    Err(dot_err) => Err(format!("{err}; DoT fallback {dot} failed: {dot_err}")),
                }
            }
        }
    }

    pub fn resolve(&self, query: &[u8]) -> Result<Vec<u8>, String> {
        let (kind, url, cached_fallback) = {
            let g = self.state.lock().unwrap();
            (
                g.kind.clone(),
                g.url.clone(),
                g.doh_dot_fallback.clone(),
            )
        };
        let timeout = self.timeout;
        match kind.as_str() {
            "system" => {
                let mut servers: Vec<String> = system_nameservers()
                    .into_iter()
                    .filter(|s| !is_loopback(s))
                    .collect();
                if servers.is_empty() {
                    servers = vec!["1.1.1.1".into(), "8.8.8.8".into()];
                }
                let mut last = "no system resolver".to_string();
                for server in servers {
                    match udp_exchange(&server, 53, query, timeout) {
                        Ok(reply) => return Ok(reply),
                        Err(e) => last = e,
                    }
                }
                Err(last)
            }
            "plain" => {
                let mut last = "no plain resolver".to_string();
                for entry in url.replace(';', ",").split(',') {
                    let entry = entry.trim();
                    if entry.is_empty() {
                        continue;
                    }
                    let (host, port) = entry
                        .rsplit_once(':')
                        .and_then(|(h, p)| p.parse::<u16>().ok().map(|port| (h, port)))
                        .unwrap_or((entry, 53));
                    match udp_exchange(host, port, query, timeout).or_else(|_| tcp_exchange(host, port, query, timeout)) {
                        Ok(reply) => return Ok(reply),
                        Err(e) => last = e,
                    }
                }
                Err(last)
            }
            "doh" => self.resolve_doh(&url, cached_fallback.as_deref(), query, timeout),
            "dot" => dot_exchange(&url, query, timeout),
            _ => Err(format!("unknown upstream type: {kind}")),
        }
    }
}

pub fn doh_probe(url: &str, timeout: Duration) -> Result<Duration, String> {
    let query = wire::build_query(0x1234, "example.com", 1);
    let start = Instant::now();
    let reply = doh_exchange(url, &query, timeout)?;
    if reply.len() >= 12 {
        Ok(start.elapsed())
    } else {
        Err("short probe reply".into())
    }
}

pub fn dot_probe(url: &str, timeout: Duration) -> Result<Duration, String> {
    let query = wire::build_query(0x1234, "example.com", 1);
    let start = Instant::now();
    let reply = dot_exchange(url, &query, timeout)?;
    if reply.len() >= 12 {
        Ok(start.elapsed())
    } else {
        Err("short probe reply".into())
    }
}

pub fn plain_probe(server: &str, timeout: Duration) -> Result<Duration, String> {
    let query = wire::build_query(0x1234, "example.com", 1);
    let start = Instant::now();
    let reply = udp_exchange(server, 53, &query, timeout)?;
    if reply.len() >= 12 {
        Ok(start.elapsed())
    } else {
        Err("short probe reply".into())
    }
}
