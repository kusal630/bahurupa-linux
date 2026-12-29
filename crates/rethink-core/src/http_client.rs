//! Small blocking HTTP/1.1 client over plain TCP or rustls.
//!
//! Used for blocklist downloads, GeoIP dumps and DNS-over-HTTPS. It deliberately
//! does not follow redirects unless asked and never uses a proxy set in the
//! environment; the daemon's own proxy configuration is applied separately.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&lower))
            .map(|(_, v)| v.as_str())
    }
}

struct UrlParts {
    scheme: String,
    host: String,
    port: u16,
    path: String,
}

fn parse_url(url: &str) -> Result<UrlParts, String> {
    let (scheme, rest) = url.split_once("://").ok_or_else(|| format!("bad url: {url}"))?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(format!("unsupported url scheme: {scheme}"));
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']').ok_or_else(|| "bad IPv6 url".to_string())?;
        let host = authority[1..end].to_string();
        let port = if let Some(rest) = authority[end + 1..].strip_prefix(':') {
            rest.parse::<u16>().map_err(|_| "bad port".to_string())?
        } else if scheme == "https" {
            443
        } else {
            80
        };
        (host, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().map_err(|_| "bad port".to_string())?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), if scheme == "https" { 443 } else { 80 })
    };
    if host.is_empty() {
        return Err("empty host".into());
    }
    Ok(UrlParts { scheme, host, port, path })
}

/// Bootstrap IPs for well-known DoH/DoT providers. Using these means a poisoned
/// or blocked local resolver cannot prevent encrypted DNS from coming up.
pub fn bootstrap_ips(host: &str) -> Vec<IpAddr> {
    match host.to_ascii_lowercase().as_str() {
        "cloudflare-dns.com" | "one.one.one.one" => vec![
            "1.1.1.1".parse().unwrap(),
            "1.0.0.1".parse().unwrap(),
        ],
        "dns.google" => vec!["8.8.8.8".parse().unwrap(), "8.8.4.4".parse().unwrap()],
        "dns.quad9.net" => vec!["9.9.9.9".parse().unwrap(), "149.112.112.112".parse().unwrap()],
        "dns.adguard-dns.com" => vec![
            "94.140.14.14".parse().unwrap(),
            "94.140.15.15".parse().unwrap(),
        ],
        _ => Vec::new(),
    }
}

pub fn resolve_host(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let boot = bootstrap_ips(host);
    if !boot.is_empty() {
        return Ok(boot.into_iter().map(|ip| SocketAddr::new(ip, port)).collect());
    }
    let mut addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {host}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("resolve {host}: no addresses"));
    }
    // Prefer IPv4; plenty of networks still have broken IPv6.
    addrs.sort_by_key(|a| if a.is_ipv4() { 0 } else { 1 });
    Ok(addrs)
}

pub fn connect_tcp(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let addrs = resolve_host(host, port)?;
    let mut last = String::from("no address");
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => {
                let _ = stream.set_read_timeout(Some(timeout));
                let _ = stream.set_write_timeout(Some(timeout));
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(e) => last = format!("connect {addr}: {e}"),
        }
    }
    Err(last)
}

pub fn tls_config() -> Arc<rustls::ClientConfig> {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        // Deliberately use the ring provider: no aws-lc-rs C build, smaller binary.
        // The deprecation note only concerns optional post-quantum key exchange,
        // which is irrelevant for TLS to conservative TLS-terminating hosts here.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let builder = rustls::ClientConfig::builder();
    Arc::new(builder.with_root_certificates(roots).with_no_client_auth())
}

/// Last bootstrap address that completed a TLS handshake. Trying it first
/// avoids paying a failed-address timeout on every DNS query when one anycast
/// IP is blocked/hijacked while its sibling works (e.g. 1.1.1.1 times out but
/// 1.0.0.1 answers DoH normally).
static LAST_TLS_ADDR: Mutex<Option<SocketAddr>> = Mutex::new(None);

fn tls_connect_addr(
    host: &str,
    addr: SocketAddr,
    timeout: Duration,
) -> Result<rustls::StreamOwned<rustls::ClientConnection, TcpStream>, String> {
    let tcp = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));
    let _ = tcp.set_nodelay(true);
    let server_name = match host.parse::<IpAddr>() {
        Ok(ip) => rustls::pki_types::ServerName::IpAddress(ip.into()),
        Err(_) => rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|_| format!("invalid TLS server name: {host}"))?,
    };
    let conn = rustls::ClientConnection::new(tls_config(), server_name)
        .map_err(|e| format!("TLS setup: {e}"))?;
    let mut stream = rustls::StreamOwned::new(conn, tcp);
    // Force the handshake now so certificate errors surface clearly.
    stream
        .conn
        .complete_io(&mut stream.sock)
        .map_err(|e| format!("TLS handshake with {host} ({addr}): {e}"))?;
    Ok(stream)
}

pub fn tls_connect(host: &str, port: u16, timeout: Duration) -> Result<rustls::StreamOwned<rustls::ClientConnection, TcpStream>, String> {
    let mut addrs = resolve_host(host, port)?;
    // Try the most recently working address first.
    if let Ok(guard) = LAST_TLS_ADDR.lock() {
        if let Some(last) = *guard {
            if let Some(pos) = addrs.iter().position(|a| *a == last) {
                let found = addrs.remove(pos);
                addrs.insert(0, found);
            }
        }
    }
    // Multi-address bootstrap failover: a TCP connect can succeed while the
    // TLS handshake is blackholed on one anycast IP. Bound each attempt so a
    // blocked address cannot stall every DNS query for the full timeout.
    let attempt_timeout = if addrs.len() > 1 {
        timeout.min(Duration::from_millis(1500))
    } else {
        timeout
    };
    let mut last_error = String::from("no address");
    for addr in addrs {
        match tls_connect_addr(host, addr, attempt_timeout) {
            Ok(stream) => {
                // Restore the full timeout for the actual request/response.
                let _ = stream.sock.set_read_timeout(Some(timeout));
                let _ = stream.sock.set_write_timeout(Some(timeout));
                if let Ok(mut guard) = LAST_TLS_ADDR.lock() {
                    *guard = Some(addr);
                }
                return Ok(stream);
            }
            Err(e) => last_error = e,
        }
    }
    Err(last_error)
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let line_end = data.windows(2).position(|w| w == b"\r\n").ok_or("bad chunked response")?;
        let size_str = std::str::from_utf8(&data[..line_end]).map_err(|_| "bad chunk size")?;
        let size_str = size_str.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_str, 16).map_err(|_| "bad chunk size")?;
        data = &data[line_end + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size + 2 {
            return Err("truncated chunk".into());
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    Ok(out)
}

pub(crate) fn parse_response(raw: &[u8]) -> Result<HttpResponse, String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or("missing status line")?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("bad status line: {status_line}"))?;
    let mut headers = Vec::new();
    let mut chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
            headers.push((key, val));
        }
    }
    let body_raw = &raw[split + 4..];
    let body = if chunked {
        decode_chunked(body_raw)?
    } else {
        body_raw.to_vec()
    };
    Ok(HttpResponse { status, headers, body })
}

pub fn request(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    timeout: Duration,
    max_body: usize,
) -> Result<HttpResponse, String> {
    let parts = parse_url(url)?;
    let mut head = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept-Encoding: identity\r\n",
        parts.path, parts.host
    );
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        head.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    head.push_str("\r\n");
    let mut req = head.into_bytes();
    if let Some(b) = body {
        req.extend_from_slice(b);
    }

    let deadline = Instant::now() + timeout;
    let mut raw = Vec::new();
    if parts.scheme == "https" {
        let mut stream = tls_connect(&parts.host, parts.port, timeout)?;
        // Bound the whole request, not each phase independently: a TLS
        // handshake that consumed most of the budget must not grant another
        // full timeout for writing/reading.
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!("timeout contacting {url}"));
        }
        let _ = stream.sock.set_read_timeout(Some(remaining));
        let _ = stream.sock.set_write_timeout(Some(remaining));
        stream.write_all(&req).map_err(|e| format!("write {url}: {e}"))?;
        stream.flush().ok();
        let mut buf = [0u8; 16 * 1024];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&buf[..n]);
                    if raw.len() > max_body + 64 * 1024 {
                        return Err("response too large".into());
                    }
                    if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                        // With Content-Length we can stop early; otherwise wait for close.
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head_txt = String::from_utf8_lossy(&raw[..pos]).to_ascii_lowercase();
                            if let Some(cl) = head_txt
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
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    break;
                }
                Err(e) => return Err(format!("read {url}: {e}")),
            }
        }
    } else {
        let mut stream = connect_tcp(&parts.host, parts.port, timeout)?;
        stream.write_all(&req).map_err(|e| format!("write {url}: {e}"))?;
        stream.flush().ok();
        let mut buf = [0u8; 16 * 1024];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&buf[..n]);
                    if raw.len() > max_body + 64 * 1024 {
                        return Err("response too large".into());
                    }
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    break;
                }
                Err(e) => return Err(format!("read {url}: {e}")),
            }
        }
    }
    parse_response(&raw)
}

pub fn fetch(url: &str, user_agent: &str, timeout: Duration, max_body: usize) -> Result<Vec<u8>, String> {
    let mut current = url.to_string();
    for _ in 0..6 {
        let resp = request(
            "GET",
            &current,
            &[("User-Agent", user_agent)],
            None,
            timeout,
            max_body,
        )?;
        if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
            if let Some(location) = resp.header("location") {
                if location.starts_with("http://") || location.starts_with("https://") {
                    current = location.to_string();
                    continue;
                }
                let parts = parse_url(&current)?;
                let base = format!("{}://{}:{}", parts.scheme, parts.host, parts.port);
                current = if location.starts_with('/') {
                    format!("{base}{location}")
                } else {
                    format!("{base}/{location}")
                };
                continue;
            }
        }
        if (200..300).contains(&resp.status) {
            return Ok(resp.body);
        }
        return Err(format!("HTTP {} from {current}", resp.status));
    }
    Err("too many redirects".into())
}
