//! End-to-end tests for the dry-run daemon + HTTP API + DNS server.

use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn free_port() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.local_addr().unwrap().port()
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "rethinkd-test-{tag}-{}-{}",
        std::process::id(),
        rethink_core::config::now_secs()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct DaemonGuard {
    child: Child,
    dir: PathBuf,
    port: u16,
    dns_port: u16,
    token: String,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        std::fs::remove_dir_all(&self.dir).ok();
    }
}

fn start_daemon(tag: &str) -> DaemonGuard {
    let dir = temp_dir(tag);
    let port = free_port();
    let dns_port = free_port();
    let cfg_path = dir.join("config.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_string(&json!({
            "settings": {"listen": format!("127.0.0.1:{port}")},
            "dns": {"listen": [format!("127.0.0.1:{dns_port}")]},
        }))
        .unwrap(),
    )
    .unwrap();
    let log = std::fs::File::create(dir.join("daemon.log")).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_rethinkd"))
        .arg("--dry-run")
        .arg("--config")
        .arg(&cfg_path)
        .env("RETHINK_CONFIG", &cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::from(log))
        .spawn()
        .expect("spawn rethinkd");
    let mut guard = DaemonGuard {
        child,
        dir,
        port,
        dns_port,
        token: String::new(),
    };
    let token_path = guard.dir.join("token");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(token) = std::fs::read_to_string(&token_path) {
            let token = token.trim().to_string();
            if !token.is_empty() && TcpStream::connect(("127.0.0.1", port)).is_ok() {
                guard.token = token;
                break;
            }
        }
        if let Ok(Some(status)) = guard.child.try_wait() {
            panic!("daemon exited early: {status}");
        }
        if Instant::now() > deadline {
            let log = std::fs::read_to_string(guard.dir.join("daemon.log")).unwrap_or_default();
            panic!("daemon did not start in time; log:\n{log}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    // Give the DNS server a moment to bind.
    std::thread::sleep(Duration::from_millis(150));
    guard
}

fn http_raw(port: u16, method: &str, path: &str, headers: &[(&str, &str)], body: Option<&Value>) -> (u16, String, Vec<u8>) {
    let payload = body.map(|b| serde_json::to_vec(b).unwrap()).unwrap_or_default();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    if body.is_some() {
        stream.write_all(&payload).unwrap();
    }
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").expect("http headers");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let status: u16 = head.split_whitespace().nth(1).unwrap_or("0").parse().unwrap_or(0);
    let content_type = head
        .lines()
        .find_map(|l| l.strip_prefix("Content-Type: "))
        .unwrap_or("")
        .to_string();
    (status, content_type, raw[split + 4..].to_vec())
}

fn api(port: u16, token: &str, method: &str, path: &str, body: Option<&Value>) -> (u16, Value) {
    let headers = if token.is_empty() {
        vec![]
    } else {
        vec![("X-Auth-Token", token)]
    };
    let (status, _, bytes) = http_raw(port, method, path, &headers, body);
    let value: Value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({"error": String::from_utf8_lossy(&bytes)}));
    (status, value)
}

fn build_dns_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut q = Vec::new();
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&[0u8; 6]);
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q
}

fn dns_query(port: u16, name: &str, qtype: u16) -> Vec<u8> {
    let q = build_dns_query(0x2222, name, qtype);
    let sock = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    sock.send_to(&q, ("127.0.0.1", port)).unwrap();
    let mut buf = [0u8; 4096];
    let (n, _) = sock.recv_from(&mut buf).expect("dns reply");
    buf[..n].to_vec()
}

fn dns_query_tcp(port: u16, name: &str, qtype: u16) -> Vec<u8> {
    let q = build_dns_query(0x3333, name, qtype);
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut framed = (q.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&q);
    stream.write_all(&framed).unwrap();
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).unwrap();
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut resp = vec![0u8; len];
    stream.read_exact(&mut resp).unwrap();
    resp
}

/// Minimal UDP DNS responder that answers every A query with 203.0.113.7.
fn spawn_mock_dns_upstream() -> u16 {
    let sock = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let port = sock.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = sock.recv_from(&mut buf) {
            if n < 12 {
                continue;
            }
            let req = &buf[..n];
            // Find the end of the first question name.
            let mut i = 12;
            while i < n && req[i] != 0 {
                i += 1 + req[i] as usize;
            }
            let qend = (i + 1 + 4).min(n);
            let mut resp = Vec::new();
            resp.extend_from_slice(&req[0..2]);
            resp.extend_from_slice(&0x8180u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&[0u8; 4]);
            resp.extend_from_slice(&req[12..qend]);
            resp.extend_from_slice(&[0xc0, 0x0c]);
            resp.extend_from_slice(&1u16.to_be_bytes()); // A
            resp.extend_from_slice(&1u16.to_be_bytes()); // IN
            resp.extend_from_slice(&60u32.to_be_bytes());
            resp.extend_from_slice(&4u16.to_be_bytes());
            resp.extend_from_slice(&[203, 0, 113, 7]);
            let _ = sock.send_to(&resp, peer);
        }
    });
    port
}

fn spawn_echo() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut s = stream;
                let mut buf = [0u8; 1024];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 || s.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

fn spawn_http_proxy() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut client = stream;
                let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while head.len() < 16384 {
                    if client.read(&mut b).unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(b[0]);
                    if head.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&head).to_string();
                let target = text
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("")
                    .to_string();
                match TcpStream::connect(&target) {
                    Ok(upstream) => {
                        let _ = client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                        let _ = relay_pair(client, upstream);
                    }
                    Err(_) => {
                        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
                    }
                }
            });
        }
    });
    port
}

fn spawn_ip_proxy(ip: &'static str) -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut client = stream;
                let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while head.len() < 16384 {
                    match client.read(&mut b) {
                        Ok(0) => return,
                        Ok(_) => {
                            head.push(b[0]);
                            if head.ends_with(b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => return,
                    }
                }
                if client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .is_err()
                {
                    return;
                }
                // Drain the tunneled HTTP GET before replying.
                let _ = client.set_read_timeout(Some(Duration::from_millis(500)));
                let mut get = Vec::new();
                let mut buf = [0u8; 512];
                loop {
                    match client.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            get.extend_from_slice(&buf[..n]);
                            if get.windows(4).any(|w| w == b"\r\n\r\n") || get.len() > 4096 {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let body = format!("{ip}\n");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = client.write_all(resp.as_bytes());
                let _ = client.flush();
                let _ = client.shutdown(std::net::Shutdown::Write);
            });
        }
    });
    port
}

fn relay_pair(a: TcpStream, b: TcpStream) {
    let (mut ar, mut aw) = (a.try_clone().unwrap(), a);
    let (mut br, mut bw) = (b.try_clone().unwrap(), b);
    let t = std::thread::spawn(move || {
        let _ = std::io::copy(&mut ar, &mut bw);
        let _ = bw.shutdown(std::net::Shutdown::Write);
    });
    let _ = std::io::copy(&mut br, &mut aw);
    let _ = aw.shutdown(std::net::Shutdown::Write);
    let _ = t.join();
}

#[test]
fn daemon_api_end_to_end() {
    let d = start_daemon("api");
    let p = d.port;

    // --- auth & static assets ---
    let (status, body) = api(p, "", "GET", "/api/session", None);
    assert_eq!(status, 200);
    assert_eq!(body["authed"], false);
    assert!(body["version"].is_string());
    assert_eq!(api(p, "", "GET", "/api/status", None).0, 401);
    assert_eq!(api(p, "wrong", "GET", "/api/status", None).0, 401);
    let (_, _, index) = http_raw(p, "GET", "/", &[], None);
    assert!(String::from_utf8_lossy(&index).contains("<html"));
    let (status, ct, js) = http_raw(p, "GET", "/app.js", &[], None);
    assert_eq!(status, 200);
    assert!(ct.contains("javascript"));
    assert!(js.len() > 1000);
    for asset in ["/style.css", "/icon.svg"] {
        let (s, _, bytes) = http_raw(p, "GET", asset, &[], None);
        assert_eq!(s, 200, "{asset}");
        assert!(!bytes.is_empty());
    }
    assert_eq!(api(p, &d.token, "GET", "/api/nope", None).0, 404);

    // --- status shape ---
    let (status, s) = api(p, &d.token, "GET", "/api/status", None);
    assert_eq!(status, 200);
    assert_eq!(s["authed"], true);
    assert_eq!(s["version"], "0.3.0");
    assert_eq!(s["protected"], true);
    assert_eq!(s["mode"], "both");
    assert_eq!(s["firewall"]["dry_run"], true);
    assert_eq!(s["dns"]["hijack"], true);
    assert_eq!(s["dns"]["enabled"], true);
    assert!(s["host"]["kernel"].is_string());
    assert!(s["host"]["os"].is_string());

    // --- protection switch & matcher ---
    assert_eq!(api(p, &d.token, "POST", "/api/protected", Some(&json!({}))).0, 400);
    let (status, body) = api(p, &d.token, "POST", "/api/protected", Some(&json!({"on": false})));
    assert_eq!(status, 200);
    assert_eq!(body["protected"], false);
    let (status, body) = api(p, &d.token, "POST", "/api/dns/domain", Some(&json!({"domain": "blocked.test", "action": "block"})));
    assert_eq!(status, 200);
    assert_eq!(body["ok"], true);
    let (_, body) = api(p, &d.token, "POST", "/api/blocklists/test", Some(&json!({"domain": "blocked.test"})));
    assert_eq!(body["blocked"], false); // protected=false pauses matching
    assert_eq!(api(p, &d.token, "POST", "/api/protected", Some(&json!({"on": true}))).0, 200);
    let (_, body) = api(p, &d.token, "POST", "/api/blocklists/test", Some(&json!({"domain": "x.blocked.test"})));
    assert_eq!(body["blocked"], true);
    assert_eq!(body["reason"], "domain:block");
    assert_eq!(api(p, &d.token, "POST", "/api/dns/domain", Some(&json!({"domain": "good.blocked.test", "action": "allow"}))).0, 200);
    let (_, body) = api(p, &d.token, "POST", "/api/blocklists/test", Some(&json!({"domain": "good.blocked.test"})));
    assert_eq!(body["blocked"], false);
    assert_eq!(api(p, &d.token, "POST", "/api/dns/domain", Some(&json!({"domain": "x.test", "action": "explode"}))).0, 400);
    assert_eq!(api(p, &d.token, "POST", "/api/blocklists/test", Some(&json!({}))).0, 400);
    assert_eq!(api(p, &d.token, "DELETE", "/api/dns/domain/good.blocked.test", None).0, 200);

    // --- DNS wire replies against the live server ---
    let sink = dns_query(d.dns_port, "blocked.test", 1);
    assert_eq!(sink[3] & 0x0f, 0);
    assert_eq!(&sink[sink.len() - 4..], &[0, 0, 0, 0]);
    for (mode, rcode) in [("nxdomain", 3), ("servfail", 2), ("refused", 5)] {
        let (status, body) = api(p, &d.token, "POST", "/api/dns/blockmode", Some(&json!({"mode": mode})));
        assert_eq!(status, 200);
        assert_eq!(body["block_mode"], mode);
        let reply = dns_query(d.dns_port, "blocked.test", 1);
        assert_eq!(reply[3] & 0x0f, rcode, "mode {mode}");
    }
    assert_eq!(api(p, &d.token, "POST", "/api/dns/blockmode", Some(&json!({"mode": "bogus"}))).0, 400);
    assert_eq!(api(p, &d.token, "POST", "/api/dns/blockmode", Some(&json!({"mode": "sinkhole"}))).0, 200);

    // --- logs / stats after DNS queries ---
    let (_, dns) = api(p, &d.token, "GET", "/api/dns", None);
    assert_eq!(dns["block_mode"], "sinkhole");
    assert!(dns["log"].as_array().unwrap().iter().any(|e| e["name"] == "blocked.test" && e["blocked"] == true));
    let (_, stats) = api(p, &d.token, "GET", "/api/stats", None);
    assert!(stats["queries"].as_u64().unwrap() >= 4);
    assert_eq!(stats["series"].as_array().unwrap().len(), 60);
    assert_eq!(stats["hourly"].as_array().unwrap().len(), 24);
    let (_, act) = api(p, &d.token, "GET", "/api/activity?limit=5", None);
    assert!(!act["events"].as_array().unwrap().is_empty());
    assert_eq!(api(p, &d.token, "POST", "/api/dns/clearlog", Some(&json!({}))).0, 200);

    // --- upstream validation ---
    assert_eq!(api(p, &d.token, "POST", "/api/dns/upstream", Some(&json!({"type": "voodoo"}))).0, 400);
    assert_eq!(api(p, &d.token, "POST", "/api/dns/upstream", Some(&json!({"type": "doh", "url": "http://insecure"}))).0, 400);
    let (status, _) = api(p, &d.token, "POST", "/api/dns/upstream", Some(&json!({"type": "doh", "url": "https://dns.example/dns-query"})));
    assert_eq!(status, 200);
    let (_, s) = api(p, &d.token, "GET", "/api/status", None);
    assert_eq!(s["dns"]["upstream_url"], "https://dns.example/dns-query");
    assert_eq!(api(p, &d.token, "POST", "/api/dns/upstream", Some(&json!({"type": "system"}))).0, 200);
    assert_eq!(api(p, &d.token, "POST", "/api/dns/hijack", Some(&json!({"enabled": false}))).0, 200);
    let (_, cfg) = api(p, &d.token, "GET", "/api/config", None);
    assert_eq!(cfg["dns"]["hijack"], false);
    assert_eq!(api(p, &d.token, "POST", "/api/dns/hijack", Some(&json!({"enabled": true}))).0, 200);

    // --- apps & policy ---
    let (_, apps) = api(p, &d.token, "GET", "/api/apps", None);
    assert!(apps["policy"].is_string());
    assert!(apps["apps"].is_array());
    assert_eq!(api(p, &d.token, "POST", "/api/apps", Some(&json!({"uid": 1337, "action": "block"}))).0, 200);
    let (_, cfg) = api(p, &d.token, "GET", "/api/config", None);
    assert_eq!(cfg["firewall"]["apps"]["1337"], "block");
    assert_eq!(api(p, &d.token, "POST", "/api/apps", Some(&json!({"uid": 1337, "action": "bogus"}))).0, 400);
    assert_eq!(api(p, &d.token, "POST", "/api/apps", Some(&json!({"action": "block"}))).0, 400);
    assert_eq!(api(p, &d.token, "DELETE", "/api/apps/1337", None).0, 200);
    assert_eq!(api(p, &d.token, "POST", "/api/policy", Some(&json!({"policy": "sideways"}))).0, 400);
    assert_eq!(api(p, &d.token, "POST", "/api/policy", Some(&json!({"policy": "block"}))).0, 200);
    assert_eq!(api(p, &d.token, "POST", "/api/policy", Some(&json!({"policy": "allow"}))).0, 200);

    // --- blocklists ---
    let (_, bl) = api(p, &d.token, "GET", "/api/blocklists", None);
    assert!(bl["categories"].as_array().unwrap().len() >= 7);
    assert!(bl["totals"]["domains"].as_u64().unwrap() > 0);
    assert_eq!(api(p, &d.token, "POST", "/api/blocklists", Some(&json!({"id": "social", "enabled": true}))).0, 200);
    let (_, bl) = api(p, &d.token, "GET", "/api/blocklists", None);
    assert!(bl["categories"].as_array().unwrap().iter().any(|c| c["id"] == "social" && c["enabled"] == true));
    assert_eq!(api(p, &d.token, "POST", "/api/blocklists", Some(&json!({"id": "social", "enabled": false}))).0, 200);
    assert_eq!(api(p, &d.token, "POST", "/api/blocklists/custom", Some(&json!({"url": "ftp://x"}))).0, 400);

    // --- modes ---
    assert_eq!(api(p, &d.token, "POST", "/api/mode", Some(&json!({"mode": "sideways"}))).0, 400);
    let (_, body) = api(p, &d.token, "POST", "/api/mode", Some(&json!({"mode": "dns"})));
    assert_eq!(body["mode"], "dns");
    let (_, s) = api(p, &d.token, "GET", "/api/status", None);
    assert_eq!(s["firewall"]["enabled"], false);
    assert_eq!(api(p, &d.token, "POST", "/api/mode", Some(&json!({"mode": "firewall"}))).0, 200);
    std::thread::sleep(Duration::from_millis(250));
    let (_, dns) = api(p, &d.token, "GET", "/api/dns", None);
    assert_eq!(dns["enabled"], false);
    assert!(dns["listening"].as_array().unwrap().is_empty());
    let (_, body) = api(p, &d.token, "POST", "/api/mode", Some(&json!({"mode": "both"})));
    assert_eq!(body["mode"], "both");

    // --- proxy ---
    let (_, px) = api(p, &d.token, "GET", "/api/proxy", None);
    assert_eq!(px["password_set"], false);
    assert_eq!(api(p, &d.token, "POST", "/api/proxy/toggle", Some(&json!({"enabled": true}))).0, 400);
    assert_eq!(api(p, &d.token, "POST", "/api/proxy", Some(&json!({"type": "bogus"}))).0, 400);
    let local_port = free_port();
    let (status, _) = api(p, &d.token, "POST", "/api/proxy", Some(&json!({
        "type": "socks5s", "host": "127.0.0.1", "port": 3128, "local_port": local_port, "password": "secret"
    })));
    assert_eq!(status, 200);
    let (_, px) = api(p, &d.token, "GET", "/api/proxy", None);
    assert_eq!(px["password_set"], true);
    assert!(px.as_object().unwrap().get("password").is_none());
    assert_eq!(px["type"], "socks5s");
    assert!(px["exempt_cidrs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "162.159.192.0/20"));
    assert_eq!(
        api(p, &d.token, "POST", "/api/proxy", Some(&json!({"exempt_cidrs": ["not-a-cidr"]}))).0,
        400
    );
    let (status, _) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy",
        Some(&json!({"exempt_cidrs": ["203.0.113.7", "2001:db8::/32"]})),
    );
    assert_eq!(status, 200);
    let (_, px) = api(p, &d.token, "GET", "/api/proxy", None);
    assert_eq!(px["exempt_cidrs"], json!(["203.0.113.7/32", "2001:db8::/32"]));
    assert_eq!(api(p, &d.token, "POST", "/api/proxy", Some(&json!({"enabled": false}))).0, 200);

    // --- config export/import validation ---
    let (_, cfg) = api(p, &d.token, "GET", "/api/config", None);
    assert!(cfg.get("token").is_none());
    assert!(!cfg.to_string().contains(&d.token));
    assert_eq!(api(p, &d.token, "POST", "/api/config", Some(&json!({"nope": 1}))).0, 400);
    assert_eq!(api(p, &d.token, "POST", "/api/config", Some(&json!({"proxy": "socks"}))).0, 400);
    let (status, body) = api(p, &d.token, "POST", "/api/config", Some(&json!({"domains": {"block": ["via-import.test"], "allow": []}})));
    assert_eq!(status, 200);
    assert!(body["mode"].is_string());
    let (_, body) = api(p, &d.token, "POST", "/api/blocklists/test", Some(&json!({"domain": "x.via-import.test"})));
    assert_eq!(body["blocked"], true);

    // --- settings ---
    let (_, settings) = api(p, &d.token, "GET", "/api/settings", None);
    assert_eq!(settings["version"], "0.3.0");
    assert_eq!(settings["dry_run"], true);
    assert_eq!(settings["token_hint"].as_str().unwrap().len(), 8);
    assert_eq!(api(p, &d.token, "POST", "/api/settings", Some(&json!({"listen": "127.0.0.1:9"}))).0, 400);
    assert_eq!(api(p, &d.token, "POST", "/api/settings", Some(&json!({"theme": "light", "start_protected": false}))).0, 200);
    let (_, settings) = api(p, &d.token, "GET", "/api/settings", None);
    assert_eq!(settings["theme"], "light");
    assert_eq!(settings["start_protected"], false);

    // --- bypass config API (no network probes in automated tests) ---
    let (_, bp) = api(p, &d.token, "GET", "/api/bypass", None);
    assert_eq!(bp["config"]["prefer"], "doh");
    assert!(bp["techniques"].as_array().unwrap().len() >= 4);
    assert!(bp["limitations"].as_array().unwrap().len() >= 3);
    assert_eq!(api(p, &d.token, "POST", "/api/bypass", Some(&json!({"prefer": "bogus"}))).0, 400);
    assert_eq!(api(p, &d.token, "POST", "/api/bypass", Some(&json!({"custom_doh": "http://bad"}))).0, 400);
    let (status, bp) = api(p, &d.token, "POST", "/api/bypass", Some(&json!({
        "prefer": "dot", "provider": "quad9", "custom_doh": "https://resolver.example/dns-query"
    })));
    assert_eq!(status, 200);
    assert_eq!(bp["config"]["prefer"], "dot");
    assert_eq!(bp["config"]["provider"], "quad9");
    let (status, bp) = api(p, &d.token, "POST", "/api/bypass/disable", Some(&json!({})));
    assert_eq!(status, 200);
    assert_eq!(bp["active"], false);
}

#[test]
fn daemon_dns_upstream_udp_and_tcp_forwarding() {
    let d = start_daemon("dns-upstream");
    let p = d.port;
    let upstream_port = spawn_mock_dns_upstream();
    let (status, _) = api(
        p,
        &d.token,
        "POST",
        "/api/dns/upstream",
        Some(&json!({"type": "plain", "url": format!("127.0.0.1:{upstream_port}")})),
    );
    assert_eq!(status, 200);

    // UDP path sends a cache-miss query to the mock plain upstream and returns its A record.
    let udp = dns_query(d.dns_port, "upstream.example", 1);
    assert_eq!(udp[3] & 0x0f, 0);
    assert_eq!(&udp[udp.len() - 4..], &[203, 0, 113, 7]);
    // TCP DNS listener serves the same query.
    let tcp = dns_query_tcp(d.dns_port, "upstream-tcp.example", 1);
    assert_eq!(tcp[3] & 0x0f, 0);
    assert_eq!(&tcp[tcp.len() - 4..], &[203, 0, 113, 7]);
    // Both show up in stats / query log.
    let (_, dns) = api(p, &d.token, "GET", "/api/dns", None);
    let names: Vec<String> = dns["log"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["name"].as_str().map(|s| s.to_string()))
        .collect();
    assert!(names.iter().any(|n| n == "upstream.example"), "{names:?}");
    assert!(names.iter().any(|n| n == "upstream-tcp.example"), "{names:?}");
    // Restore system resolver.
    assert_eq!(
        api(p, &d.token, "POST", "/api/dns/upstream", Some(&json!({"type": "system"}))).0,
        200
    );
}

#[test]
fn daemon_proxy_import_use_and_tunnel_test() {
    let d = start_daemon("proxy-import");
    let p = d.port;
    let echo = spawn_echo();
    let proxy_port = spawn_http_proxy();

    let (_, before) = api(p, &d.token, "GET", "/api/proxy", None);
    assert_eq!(before["profile_count"], 0);
    assert_eq!(before["profiles"].as_array().unwrap().len(), 0);
    assert!(before["rotation"].is_object());
    assert_eq!(before["rotation"]["enabled"], false);
    assert_eq!(before["rotation"]["interval_secs"], 300);
    assert_eq!(before["rotation"]["last_index"], -1);
    assert!(before["public_ip"].is_object());
    assert_eq!(before["public_ip"]["ip"], "");

    // Bad imports are rejected cleanly.
    assert_eq!(
        api(p, &d.token, "POST", "/api/proxy/import", Some(&json!({"url": "ftp://x"}))).0,
        400
    );
    assert_eq!(
        api(p, &d.token, "POST", "/api/proxy/import", Some(&json!({"text": "nothing here"}))).0,
        400
    );
    assert_eq!(
        api(p, &d.token, "POST", "/api/proxy/import", Some(&json!({}))).0,
        400
    );

    // Reserve a local transparent-proxy listener port (separate from the
    // upstream mock proxy port so both can bind on loopback in this test).
    let local_listen = free_port();
    let (status, _) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy",
        Some(&json!({"local_port": local_listen, "enabled": false})),
    );
    assert_eq!(status, 200);

    // Import two proxies (one live, one dead for failure tests).
    let dead_port = free_port();
    let text = format!(
        "http://alice:secret@127.0.0.1:{proxy_port}#Local%20HTTP\nsocks5://127.0.0.1:{dead_port}\n"
    );
    let (status, data) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/import",
        Some(&json!({"text": text})),
    );
    assert_eq!(status, 200, "{data}");
    assert_eq!(data["imported"], 2);
    assert_eq!(data["added"], 2);
    assert_eq!(data["total"], 2);
    assert_eq!(data["activated"], false);
    assert_eq!(data["profiles"].as_array().unwrap().len(), 2);
    assert_eq!(data["profiles"][0]["name"], "Local HTTP");
    assert_eq!(data["profiles"][0]["type"], "http");
    assert_eq!(data["profiles"][0]["username"], "alice");
    assert_eq!(data["profiles"][0]["password_set"], true);
    // Passwords are never returned by the API.
    assert!(data["profiles"][0].get("password").is_none());
    assert!(!data["profiles"].to_string().contains("secret"));

    // Re-importing is idempotent.
    let (status, again) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/import",
        Some(&json!({"text": text, "activate": true})),
    );
    assert_eq!(status, 200);
    assert_eq!(again["added"], 0);
    assert_eq!(again["total"], 2);
    assert_eq!(again["activated"], true);
    assert_eq!(again["enabled"], true);
    assert_eq!(again["type"], "http");
    assert_eq!(again["host"], "127.0.0.1");
    assert_eq!(again["port"], proxy_port);
    assert_eq!(again["profiles"][0]["active"], true);
    assert!(again["listening_port"].as_u64().unwrap() > 0);

    // Use profile 1 (the dead socks5 proxy) and test both profiles.
    let (status, used) = api(p, &d.token, "POST", "/api/proxy/use", Some(&json!({"index": 1})));
    assert_eq!(status, 200, "{used}");
    assert_eq!(used["type"], "socks5");
    assert_eq!(used["port"], dead_port);
    assert_eq!(used["profiles"][1]["active"], true);
    assert_eq!(used["profiles"][0]["active"], false);

    // Tunnel test through the dead profile fails honestly.
    let (status, tested) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/test",
        Some(&json!({"index": 1, "target": format!("127.0.0.1:{echo}")})),
    );
    assert_eq!(status, 200, "{tested}");
    assert_eq!(tested["ok"], false);
    assert!(tested["error"].is_string());

    // Tunnel test through the working profile succeeds and echoes data.
    let (status, tested) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/test",
        Some(&json!({"index": 0, "target": format!("127.0.0.1:{echo}")})),
    );
    assert_eq!(status, 200, "{tested}");
    assert_eq!(tested["ok"], true, "{tested}");
    assert!(tested["elapsed_ms"].is_u64());
    assert!(
        tested["detail"].as_str().unwrap_or("").contains("verified"),
        "{tested}"
    );
    let (_, px) = api(p, &d.token, "GET", "/api/proxy", None);
    assert_eq!(px["last_test"]["ok"], true);
    assert_eq!(px["last_test"]["endpoint"], format!("http://127.0.0.1:{proxy_port}"));

    // Activate profile 0, then test using the current config (no index).
    let (status, _) = api(p, &d.token, "POST", "/api/proxy/use", Some(&json!({"index": 0})));
    assert_eq!(status, 200);
    let (_, tested) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/test",
        Some(&json!({"target": format!("127.0.0.1:{echo}")})),
    );
    assert_eq!(tested["ok"], true, "{tested}");
    assert_eq!(tested["source"], "current");

    // Bad test / profile inputs.
    assert_eq!(
        api(p, &d.token, "POST", "/api/proxy/test", Some(&json!({"target": "no-port"}))).0,
        400
    );
    assert_eq!(
        api(p, &d.token, "POST", "/api/proxy/test", Some(&json!({"index": 99}))).0,
        400
    );
    assert_eq!(api(p, &d.token, "POST", "/api/proxy/use", Some(&json!({"index": 99}))).0, 400);
    assert_eq!(api(p, &d.token, "DELETE", "/api/proxy/profile/99", None).0, 400);

    // Remove profile 0; remaining list shrinks and the API never leaked the password.
    let (status, removed) = api(p, &d.token, "DELETE", "/api/proxy/profile/0", None);
    assert_eq!(status, 200, "{removed}");
    assert_eq!(removed["profile_count"], 1);
    assert_eq!(removed["profiles"].as_array().unwrap().len(), 1);
    assert_eq!(removed["profiles"][0]["type"], "socks5");

    // Disabling stops the local listener.
    assert_eq!(
        api(p, &d.token, "POST", "/api/proxy", Some(&json!({"enabled": false}))).0,
        200
    );
    let (_, px) = api(p, &d.token, "GET", "/api/proxy", None);
    assert_eq!(px["enabled"], false);
    assert_eq!(px["listening_port"], 0);
}

#[test]
fn daemon_proxy_public_ip_and_rotation_api() {
    let d = start_daemon("proxy-rotate");
    let p = d.port;
    let local_listen = free_port();
    assert_eq!(
        api(
            p,
            &d.token,
            "POST",
            "/api/proxy",
            Some(&json!({"local_port": local_listen, "enabled": false}))
        )
        .0,
        200
    );

    // Enabling auto-rotation with fewer than two profiles is a 400.
    let (status, body) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/rotation",
        Some(&json!({"enabled": true})),
    );
    assert_eq!(status, 400, "{body}");
    assert!(body["error"].is_string());
    // Invalid values are rejected with 400.
    for bad in [
        json!({"interval_secs": 0}),
        json!({"interval_secs": 99999999999u64}),
        json!({"interval_minutes": 0}),
        json!({"interval_minutes": -1}),
        json!({"enabled": "yes"}),
        json!({"interval_minutes": "abc"}),
    ] {
        let (status, body) = api(p, &d.token, "POST", "/api/proxy/rotation", Some(&bad));
        assert_eq!(status, 400, "{bad} -> {body}");
        assert!(body["error"].is_string(), "{body}");
    }
    // Manual rotation without enough profiles returns 200 with ok:false.
    let (status, rot) = api(p, &d.token, "POST", "/api/proxy/rotate", Some(&json!({})));
    assert_eq!(status, 200, "{rot}");
    assert_eq!(rot["ok"], false);
    assert!(rot["error"].is_string());
    assert_eq!(rot["changed"], false);
    assert!(rot["attempts"].as_array().unwrap().is_empty());

    // Two mock HTTP proxies with different public IP echo bodies.
    let port_a = spawn_ip_proxy("1.2.3.4");
    let port_b = spawn_ip_proxy("5.6.7.8");
    let text = format!("http://127.0.0.1:{port_a}#Alpha\nhttp://127.0.0.1:{port_b}#Beta\n");
    let (status, imported) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/import",
        Some(&json!({"text": text})),
    );
    assert_eq!(status, 200, "{imported}");
    assert_eq!(imported["profile_count"], 2);

    // Enabling rotation with interval_minutes activates profile 0 and schedules.
    let before = rethink_core::config::now_secs();
    let (status, cfg) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/rotation",
        Some(&json!({"enabled": true, "interval_minutes": 1})),
    );
    assert_eq!(status, 200, "{cfg}");
    assert_eq!(cfg["ok"], true);
    assert_eq!(cfg["rotation"]["enabled"], true);
    assert_eq!(cfg["rotation"]["interval_secs"], 60);
    assert!(cfg["rotation"]["next_at"].as_i64().unwrap() >= before + 60);
    assert_eq!(cfg["enabled"], true);
    assert_eq!(cfg["profiles"][0]["active"], true);
    let (_, status_doc) = api(p, &d.token, "GET", "/api/status", None);
    assert_eq!(status_doc["protected"], true);

    // Public IP check through the active proxy (POST and GET forms).
    let (status, checked) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/public-ip",
        Some(&json!({})),
    );
    assert_eq!(status, 200, "{checked}");
    assert_eq!(checked["ok"], true, "{checked}");
    assert_eq!(checked["public_ip"]["ip"], "1.2.3.4");
    assert_eq!(checked["public_ip"]["via_proxy"], true);
    assert_eq!(
        checked["public_ip"]["endpoint"],
        format!("http://127.0.0.1:{port_a}")
    );
    assert!(checked["public_ip"]["elapsed_ms"].is_u64());
    let (status, checked_get) = api(p, &d.token, "GET", "/api/proxy/public-ip", None);
    assert_eq!(status, 200, "{checked_get}");
    assert_eq!(checked_get["public_ip"]["ip"], "1.2.3.4");

    // Manual rotation switches to profile 1, verifies its IP and persists.
    let (status, rotated) = api(p, &d.token, "POST", "/api/proxy/rotate", Some(&json!({})));
    assert_eq!(status, 200, "{rotated}");
    assert_eq!(rotated["ok"], true, "{rotated}");
    assert_eq!(rotated["changed"], true);
    assert_eq!(rotated["previous_ip"], "1.2.3.4");
    assert_eq!(rotated["new_ip"], "5.6.7.8");
    assert_eq!(rotated["profile"]["index"], 1);
    assert_eq!(rotated["profile"]["name"], "Beta");
    assert_eq!(
        rotated["profile"]["endpoint"],
        format!("http://127.0.0.1:{port_b}")
    );
    assert!(!rotated["attempts"].as_array().unwrap().is_empty());
    assert_eq!(rotated["rotation"]["last_index"], 1);
    assert_eq!(rotated["rotation"]["last_profile"], "Beta");
    assert_eq!(rotated["rotation"]["last_ip"], "5.6.7.8");
    assert_eq!(rotated["profiles"][1]["active"], true);
    assert_eq!(rotated["profiles"][0]["active"], false);
    assert_eq!(rotated["host"].as_str(), Some("127.0.0.1"));
    assert_eq!(rotated["port"], json!(port_b));
    let disk: Value =
        serde_json::from_str(&std::fs::read_to_string(d.dir.join("config.json")).unwrap()).unwrap();
    assert_eq!(disk["proxy"]["rotation"]["last_ip"], "5.6.7.8");
    assert_eq!(disk["proxy"]["rotation"]["last_profile"], "Beta");
    assert_eq!(disk["proxy"]["rotation"]["last_index"], 1);
    assert_eq!(disk["proxy"]["port"], json!(port_b));

    // One failing profile is skipped and the next working profile is chosen.
    let dead_port = {
        let l = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        l.local_addr().unwrap().port()
    };
    let (status, added) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/import",
        Some(&json!({"text": format!("http://127.0.0.1:{dead_port}#Dead\n")})),
    );
    assert_eq!(status, 200, "{added}");
    assert_eq!(added["profile_count"], 3);
    let (status, skipped) = api(p, &d.token, "POST", "/api/proxy/rotate", Some(&json!({})));
    assert_eq!(status, 200, "{skipped}");
    assert_eq!(skipped["ok"], true, "{skipped}");
    assert_eq!(skipped["profile"]["index"], 0);
    assert_eq!(skipped["profile"]["name"], "Alpha");
    assert_eq!(skipped["previous_ip"], "5.6.7.8");
    assert_eq!(skipped["new_ip"], "1.2.3.4");
    assert_eq!(skipped["changed"], true);
    let attempts = skipped["attempts"].as_array().unwrap();
    assert_eq!(attempts.len(), 2, "{skipped}");
    assert_eq!(attempts[0]["index"], 2);
    assert_eq!(attempts[0]["ok"], false);
    assert!(attempts[0]["error"].is_string());
    assert_eq!(attempts[1]["index"], 0);
    assert_eq!(attempts[1]["ok"], true);
    assert_eq!(attempts[1]["ip"], "1.2.3.4");

    // Scheduler: enabling with a 1 s interval fires via the daemon maintenance loop.
    let (status, sched) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/rotation",
        Some(&json!({"enabled": true, "interval_secs": 1})),
    );
    assert_eq!(status, 200, "{sched}");
    assert_eq!(sched["rotation"]["interval_secs"], 1);
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut fired = false;
    while Instant::now() < deadline {
        let (_, px) = api(p, &d.token, "GET", "/api/proxy", None);
        if px["rotation"]["last_at"].as_i64().unwrap_or(0) > 0
            && px["rotation"]["last_ip"] == "5.6.7.8"
        {
            fired = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(fired, "scheduler did not fire auto-rotation");

    // Disabling clears next_at and stops further rotations.
    let (status, disabled) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/rotation",
        Some(&json!({"enabled": false})),
    );
    assert_eq!(status, 200, "{disabled}");
    assert_eq!(disabled["rotation"]["enabled"], false);
    assert_eq!(disabled["rotation"]["next_at"], 0);
    let wait_busy = Instant::now() + Duration::from_secs(5);
    loop {
        let (_, px) = api(p, &d.token, "GET", "/api/proxy", None);
        if !px["rotation"]["busy"].as_bool().unwrap_or(false) {
            break;
        }
        if Instant::now() > wait_busy {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let (_, before_idle) = api(p, &d.token, "GET", "/api/proxy", None);
    let last_at = before_idle["rotation"]["last_at"].as_i64().unwrap_or(0);
    std::thread::sleep(Duration::from_millis(2200));
    let (_, after_idle) = api(p, &d.token, "GET", "/api/proxy", None);
    assert_eq!(after_idle["rotation"]["last_at"].as_i64().unwrap_or(0), last_at);
}

#[test]
fn daemon_proxy_rotation_same_ip_is_rejected() {
    let d = start_daemon("proxy-same-ip");
    let p = d.port;
    let local_listen = free_port();
    assert_eq!(
        api(
            p,
            &d.token,
            "POST",
            "/api/proxy",
            Some(&json!({"local_port": local_listen, "enabled": false}))
        )
        .0,
        200
    );
    let port_a = spawn_ip_proxy("1.2.3.4");
    let port_b = spawn_ip_proxy("1.2.3.4");
    let text = format!("http://127.0.0.1:{port_a}#One\nhttp://127.0.0.1:{port_b}#Two\n");
    let (status, _) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/import",
        Some(&json!({"text": text})),
    );
    assert_eq!(status, 200);
    let (status, used) = api(p, &d.token, "POST", "/api/proxy/use", Some(&json!({"index": 0})));
    assert_eq!(status, 200, "{used}");
    let (status, checked) = api(p, &d.token, "POST", "/api/proxy/public-ip", Some(&json!({})));
    assert_eq!(status, 200, "{checked}");
    assert_eq!(checked["public_ip"]["ip"], "1.2.3.4");

    let (status, rotated) = api(p, &d.token, "POST", "/api/proxy/rotate", Some(&json!({})));
    assert_eq!(status, 200, "{rotated}");
    assert_eq!(rotated["ok"], false, "{rotated}");
    assert_eq!(rotated["changed"], false);
    assert!(rotated["new_ip"].is_null());
    assert!(
        rotated["error"]
            .as_str()
            .unwrap_or("")
            .contains("same public IP"),
        "{rotated}"
    );
    assert!(
        rotated["rotation"]["last_error"]
            .as_str()
            .unwrap_or("")
            .contains("same public IP"),
        "{rotated}"
    );
    let attempts = rotated["attempts"].as_array().unwrap();
    assert!(!attempts.is_empty());
    assert!(attempts
        .iter()
        .all(|a| a["ok"] == true && a["same_ip"] == true));

    // The previously active profile stays active.
    let (_, px) = api(p, &d.token, "GET", "/api/proxy", None);
    assert_eq!(px["port"], json!(port_a));
    assert_eq!(px["profiles"][0]["active"], true);
    assert_eq!(px["profiles"][1]["active"], false);
}

#[test]
#[cfg(unix)]
fn daemon_rejects_bad_requests_and_stops_on_sigterm() {
    let mut d = start_daemon("sigterm");
    let p = d.port;
    // Bad JSON and non-object body -> 400.
    let mut stream = TcpStream::connect(("127.0.0.1", p)).unwrap();
    let req = format!(
        "POST /api/protected HTTP/1.1\r\nHost: x\r\nX-Auth-Token: {}\r\nContent-Length: 5\r\nConnection: close\r\n\r\n{{bad!",
        d.token
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();
    assert!(resp.starts_with("HTTP/1.1 400"), "{resp}");
    let (status, body) = api(p, &d.token, "POST", "/api/protected", Some(&json!([1, 2, 3])));
    assert_eq!(status, 400);
    assert!(body["error"].is_string());

    // SIGTERM should let the daemon exit cleanly.
    unsafe {
        libc::kill(d.child.id() as i32, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(Some(_)) = d.child.try_wait() {
            return;
        }
        if Instant::now() > deadline {
            panic!("daemon did not exit on SIGTERM");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}
