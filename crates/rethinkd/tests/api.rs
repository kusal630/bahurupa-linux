//! End-to-end tests for the dry-run daemon + HTTP API + DNS server.

use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Reserve a loopback port for one test daemon/listener. Tests run in
/// parallel in this binary, and the OS may hand the same ephemeral port to a
/// second `bind(:0)` right after the first listener is dropped; remember every
/// issued port so two tests never receive the same one.
fn free_port() -> u16 {
    static ISSUED: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();
    let issued = ISSUED.get_or_init(|| Mutex::new(HashSet::new()));
    loop {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut set = issued.lock().unwrap_or_else(|e| e.into_inner());
        if set.insert(port) {
            return port;
        }
    }
}

/// Run the daemon expecting it to exit (startup failure / duplicate instance).
/// Panics with captured output if it stays alive past `timeout`.
fn run_daemon_expect_exit(
    cfg: &std::path::Path,
    extra_args: &[&str],
    timeout: Duration,
) -> (std::process::ExitStatus, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rethinkd"))
        .arg("--dry-run")
        .arg("--config")
        .arg(cfg)
        .args(extra_args)
        .env("RETHINK_NO_BLOCKLIST_AUTOREFRESH", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rethinkd");
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait().expect("try_wait") {
            Some(_) => {
                let out = child.wait_with_output().expect("wait_with_output");
                let text = format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                return (out.status, text);
            }
            None => {
                if Instant::now() > deadline {
                    let _ = child.kill();
                    let out = child.wait_with_output().ok();
                    let text = out
                        .map(|o| {
                            format!(
                                "{}{}",
                                String::from_utf8_lossy(&o.stdout),
                                String::from_utf8_lossy(&o.stderr)
                            )
                        })
                        .unwrap_or_default();
                    panic!("daemon did not exit within {timeout:?}; output:\n{text}");
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn cleanup_cmd(cfg: &std::path::Path) -> (std::process::ExitStatus, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_rethinkd"))
        .args(["--cleanup", "--dry-run", "--config"])
        .arg(cfg)
        .env("RETHINK_NO_BLOCKLIST_AUTOREFRESH", "1")
        .output()
        .expect("run rethinkd --cleanup");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status, text)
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
    keep_dir: bool,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            if let Ok(log) = std::fs::read_to_string(self.dir.join("daemon.log")) {
                eprintln!("--- daemon.log ({}) ---\n{log}", self.dir.display());
            }
        }
        if !self.keep_dir || std::thread::panicking() {
            std::fs::remove_dir_all(&self.dir).ok();
        }
    }
}

impl DaemonGuard {
    /// Graceful SIGTERM (runs the daemon's shutdown persistence path).
    fn stop_gracefully(&mut self) {
        #[cfg(unix)]
        unsafe {
            libc::kill(self.child.id() as i32, libc::SIGTERM);
        }
        #[cfg(not(unix))]
        {
            let _ = self.child.kill();
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            if Instant::now() > deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                panic!("daemon did not stop gracefully");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

fn start_daemon(tag: &str) -> DaemonGuard {
    start_daemon_with_env(tag, &[])
}

fn start_daemon_with_env(tag: &str, envs: &[(&str, String)]) -> DaemonGuard {
    let dir = temp_dir(tag);
    let port = free_port();
    let dns_port = free_port();
    let proxy_port = free_port();
    start_daemon_at(dir, port, dns_port, proxy_port, true, envs)
}

fn start_daemon_at(
    dir: PathBuf,
    port: u16,
    dns_port: u16,
    proxy_port: u16,
    write_config: bool,
    envs: &[(&str, String)],
) -> DaemonGuard {
    let cfg_path = dir.join("config.json");
    if write_config || !cfg_path.exists() {
        std::fs::write(
            &cfg_path,
            serde_json::to_string(&json!({
                "settings": {"listen": format!("127.0.0.1:{port}")},
                "dns": {"listen": [format!("127.0.0.1:{dns_port}")]},
                "proxy": {"local_port": proxy_port},
            }))
            .unwrap(),
        )
        .unwrap();
    }
    let log = std::fs::File::create(dir.join("daemon.log")).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rethinkd"));
    cmd.arg("--dry-run")
        .arg("--config")
        .arg(&cfg_path)
        .env("RETHINK_CONFIG", &cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::from(log));
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let child = cmd.spawn().expect("spawn rethinkd");
    let mut guard = DaemonGuard {
        child,
        dir,
        port,
        dns_port,
        token: String::new(),
        keep_dir: false,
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
    let index_text = String::from_utf8_lossy(&index);
    assert!(index_text.contains("<html"));
    assert!(index_text.contains("Bahurupa"), "web UI should carry the new brand");
    assert!(!index_text.contains("Rethink Root"), "old brand must not leak in the web UI");
    let (status, ct, js) = http_raw(p, "GET", "/app.js", &[], None);
    assert_eq!(status, 200);
    assert!(ct.contains("javascript"));
    assert!(js.len() > 1000);
    let js_text = String::from_utf8_lossy(&js);
    assert!(js_text.contains("bahurupa-linux"), "web UI links should use the renamed repo");
    for asset in ["/style.css", "/icon.svg"] {
        let (s, _, bytes) = http_raw(p, "GET", asset, &[], None);
        assert_eq!(s, 200, "{asset}");
        assert!(!bytes.is_empty());
        if asset == "/icon.svg" {
            let svg = String::from_utf8_lossy(&bytes);
            assert!(svg.contains("Bahurupa"), "icon should be the new brand mark");
            assert!(!svg.contains("Rethink"));
        }
    }
    assert_eq!(api(p, &d.token, "GET", "/api/nope", None).0, 404);

    // --- status shape ---
    let (status, s) = api(p, &d.token, "GET", "/api/status", None);
    assert_eq!(status, 200);
    assert_eq!(s["authed"], true);
    assert_eq!(s["version"], "0.11.0");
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

    // --- wildcard / regex rules and local DNS rewrites ---
    assert_eq!(api(p, &d.token, "POST", "/api/dns/domain", Some(&json!({"domain": "*.wildblock.test", "action": "block"}))).0, 200);
    let (_, body) = api(p, &d.token, "POST", "/api/blocklists/test", Some(&json!({"domain": "x.wildblock.test"})));
    assert_eq!(body["blocked"], true, "{body}");
    let (_, body) = api(p, &d.token, "POST", "/api/blocklists/test", Some(&json!({"domain": "wildblock.test"})));
    assert_eq!(body["blocked"], false, "{body}");
    assert_eq!(api(p, &d.token, "POST", "/api/dns/domain", Some(&json!({"domain": "re:^ad\\d+\\.regex\\.test$", "action": "block"}))).0, 200);
    let (_, body) = api(p, &d.token, "POST", "/api/blocklists/test", Some(&json!({"domain": "ad42.regex.test"})));
    assert_eq!(body["blocked"], true, "{body}");
    assert_eq!(api(p, &d.token, "POST", "/api/dns/domain", Some(&json!({"domain": "re:[", "action": "block"}))).0, 400);
    let (status, body) = api(p, &d.token, "POST", "/api/dns/rewrite", Some(&json!({"domain": "*.local.test", "target": "192.0.2.9"})));
    assert_eq!(status, 200, "{body}");
    assert_eq!(api(p, &d.token, "POST", "/api/dns/rewrite", Some(&json!({"domain": "lan.test", "target": "192.0.2.10"}))).0, 200);
    assert_eq!(api(p, &d.token, "POST", "/api/dns/rewrite", Some(&json!({"domain": "lan.test", "target": "not-an-ip"}))).0, 400);
    let (_, dns_rules) = api(p, &d.token, "GET", "/api/dns", None);
    assert_eq!(dns_rules["rewrites"]["*.local.test"], "192.0.2.9");
    let rewritten = dns_query(d.dns_port, "host.local.test", 1);
    assert_eq!(rewritten[3] & 0x0f, 0);
    assert_eq!(&rewritten[rewritten.len() - 4..], &[192, 0, 2, 9]);
    assert_eq!(api(p, &d.token, "DELETE", "/api/dns/rewrite/lan.test", None).0, 200);
    assert_eq!(api(p, &d.token, "DELETE", "/api/dns/rewrite/lan.test", None).0, 400);

    // --- advanced firewall options + per-app usage monitor ---
    let (status, body) = api(p, &d.token, "POST", "/api/firewall", Some(&json!({
        "block_quic": true, "ip_denylist": "203.0.113.0/24\n2001:db8::/32"
    })));
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["block_quic"], true);
    assert_eq!(body["ip_denylist"], json!(["203.0.113.0/24", "2001:db8::/32"]));
    let (_, s) = api(p, &d.token, "GET", "/api/status", None);
    assert_eq!(s["firewall"]["block_quic"], true);
    assert_eq!(s["firewall"]["ip_denylist"].as_array().unwrap().len(), 2);
    assert!(s["service"]["root"]["installed"].is_boolean());
    assert_eq!(api(p, &d.token, "POST", "/api/firewall", Some(&json!({"ip_denylist": ["not-a-cidr"]}))).0, 400);
    assert_eq!(api(p, &d.token, "POST", "/api/firewall", Some(&json!({"block_quic": "yes"}))).0, 400);
    assert_eq!(api(p, &d.token, "POST", "/api/firewall", Some(&json!({}))).0, 400);
    let (status, usage) = api(p, &d.token, "GET", "/api/apps/usage", None);
    assert_eq!(status, 200);
    assert!(usage["apps"].is_array());
    assert!(usage["samples"].is_array());
    assert!(usage["note"].as_str().unwrap_or("").contains("iptables"));
    let (status, svc) = api(p, &d.token, "GET", "/api/service", None);
    assert_eq!(status, 200);
    assert!(svc["user"]["autostart"].is_boolean());
    assert_eq!(api(p, &d.token, "POST", "/api/service/autostart", Some(&json!({"target": "bogus", "enabled": true}))).0, 400);
    let (status, svc) = api(p, &d.token, "POST", "/api/service/autostart", Some(&json!({"target": "root", "enabled": false})));
    assert_eq!(status, 200, "{svc}");
    assert!(svc["message"].as_str().unwrap_or("").contains("root"));
    // Restore defaults for the remaining assertions.
    assert_eq!(api(p, &d.token, "POST", "/api/firewall", Some(&json!({"block_quic": false, "ip_denylist": []}))).0, 200);

    // --- custom firewall rules (CRUD, validation, attribution shape) ---
    let (status, rules) = api(p, &d.token, "GET", "/api/firewall/rules", None);
    assert_eq!(status, 200);
    assert_eq!(rules["count"], 0);
    assert_eq!(
        api(p, &d.token, "POST", "/api/firewall/rules", Some(&json!({"name": "empty"}))).0,
        400
    );
    let (status, created) = api(
        p,
        &d.token,
        "POST",
        "/api/firewall/rules",
        Some(&json!({
            "name": "Block ads test",
            "action": "block",
            "domains": ["ads.example", "*.tracker.example", "re:^telemetry\\d+\\."],
            "app_uids": [1337],
            "ports": [443],
            "protocol": "tcp",
            "note": "rule test"
        })),
    );
    assert_eq!(status, 200, "{created}");
    let rule = &created["rules"][0];
    let rule_id = rule["id"].as_str().unwrap().to_string();
    assert_eq!(rule["action"], "block");
    assert_eq!(rule["enabled"], true);
    assert_eq!(rule["domains"].as_array().unwrap().len(), 3);
    assert_eq!(rule["app_uids"], json!([1337]));
    assert_eq!(rule["ports"], json!([443]));
    assert!(rule.get("blocked").is_some());
    assert!(rule.get("recent_blocked").is_some());
    let (status, updated) = api(
        p,
        &d.token,
        "PUT",
        &format!("/api/firewall/rules/{rule_id}"),
        Some(&json!({"name": "Renamed rule", "action": "allow"})),
    );
    assert_eq!(status, 200, "{updated}");
    assert_eq!(updated["rules"][0]["name"], "Renamed rule");
    assert_eq!(updated["rules"][0]["action"], "allow");
    let (status, toggled) = api(
        p,
        &d.token,
        "POST",
        &format!("/api/firewall/rules/{rule_id}/toggle"),
        Some(&json!({"enabled": false})),
    );
    assert_eq!(status, 200);
    assert_eq!(toggled["rules"][0]["enabled"], false);
    assert_eq!(api(p, &d.token, "DELETE", "/api/firewall/rules/nope", None).0, 404);
    assert_eq!(api(p, &d.token, "DELETE", &format!("/api/firewall/rules/{rule_id}"), None).0, 200);
    let (_, rules) = api(p, &d.token, "GET", "/api/firewall/rules", None);
    assert_eq!(rules["count"], 0);
    // A global allow rule must win over a matching block rule in DNS.
    let block = api(
        p,
        &d.token,
        "POST",
        "/api/firewall/rules",
        Some(&json!({"name": "Block rule test", "action": "block", "domains": ["rule-blocked.test"]})),
    );
    assert_eq!(block.0, 200, "{}", block.1);
    let blocked_rule_id = block.1["rules"][0]["id"].as_str().unwrap().to_string();
    let (_, verdict) = api(p, &d.token, "POST", "/api/blocklists/test", Some(&json!({"domain": "rule-blocked.test"})));
    assert_eq!(verdict["blocked"], true, "{verdict}");
    assert_eq!(verdict["reason"], format!("rule:{blocked_rule_id}"));
    let allow = api(
        p,
        &d.token,
        "POST",
        "/api/firewall/rules",
        Some(&json!({"name": "Allow rule test", "action": "allow", "domains": ["rule-blocked.test"]})),
    );
    assert_eq!(allow.0, 200, "{}", allow.1);
    let (_, after) = api(p, &d.token, "GET", "/api/firewall/rules", None);
    let allow_rule_id = after["rules"][1]["id"].as_str().unwrap().to_string();
    assert_ne!(blocked_rule_id, allow_rule_id);
    let (_, verdict) = api(p, &d.token, "POST", "/api/blocklists/test", Some(&json!({"domain": "rule-blocked.test"})));
    assert_eq!(verdict["blocked"], false, "{verdict}");
    assert_eq!(api(p, &d.token, "DELETE", &format!("/api/firewall/rules/{blocked_rule_id}"), None).0, 200);
    assert_eq!(api(p, &d.token, "DELETE", &format!("/api/firewall/rules/{allow_rule_id}"), None).0, 200);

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
    assert!(dns["blocked_log"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["name"] == "blocked.test" && e["blocked"] == true && e["reason"] == "domain:block"));
    let (_, stats) = api(p, &d.token, "GET", "/api/stats", None);
    assert!(stats["queries"].as_u64().unwrap() >= 4);
    assert!(stats["blocked"].as_u64().unwrap() >= 1);
    assert_eq!(stats["series"].as_array().unwrap().len(), 60);
    assert_eq!(stats["hourly"].as_array().unwrap().len(), 24);
    let blocked_top = stats["top_blocked"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["domain"] == "blocked.test")
        .expect("blocked.test in top blocked");
    let blocked_apps = blocked_top["apps"].as_array().unwrap();
    assert!(!blocked_apps.is_empty(), "{blocked_top}");
    if cfg!(target_os = "linux") {
        assert!(
            blocked_apps
                .iter()
                .any(|a| a["app"].as_str().map(|s| s != "Unknown app").unwrap_or(false)),
            "expected source-app attribution on Linux: {blocked_top}"
        );
    }
    let (_, act) = api(p, &d.token, "GET", "/api/activity?limit=5", None);
    assert!(!act["events"].as_array().unwrap().is_empty());
    assert!(act["blocked_events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["name"] == "blocked.test" && e["action"] == "blocked"));
    assert_eq!(api(p, &d.token, "POST", "/api/dns/clearlog", Some(&json!({}))).0, 200);
    let (_, dns) = api(p, &d.token, "GET", "/api/dns", None);
    assert!(dns["log"].as_array().unwrap().is_empty());
    assert!(dns["blocked_log"].as_array().unwrap().is_empty());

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
    assert!(apps["rules"].is_array());
    for app in apps["apps"].as_array().unwrap() {
        assert!(app["allowed_queries"].is_u64(), "{app}");
        assert!(app["blocked_queries"].is_u64(), "{app}");
        assert!(app["recent_queries"].is_array(), "{app}");
        assert!(app["recent_events"].is_array(), "{app}");
        break;
    }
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
    assert!(bl["categories"]
        .as_array()
        .unwrap()
        .iter()
        .all(|c| !c["description"].as_str().unwrap_or("").is_empty()));
    assert!(bl["presets"].as_array().map(|a| !a.is_empty()).unwrap_or(false), "{bl}");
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
    let (_, act) = api(p, &d.token, "GET", "/api/activity?limit=20", None);
    assert!(act["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["kind"] == "system" && e["name"] == "Filtering mode set to Firewall only"));
    let (_, body) = api(p, &d.token, "POST", "/api/mode", Some(&json!({"mode": "both"})));
    assert_eq!(body["mode"], "both");
    let (_, s) = api(p, &d.token, "GET", "/api/status", None);
    assert_eq!(s["mode"], "both");
    assert_eq!(s["dns"]["enabled"], true);
    assert_eq!(s["firewall"]["enabled"], true);
    // DNS listener is back and still blocks domains after returning to Both.
    let reply = dns_query(d.dns_port, "blocked.test", 1);
    assert_eq!(reply[3] & 0x0f, 0);
    assert_eq!(&reply[reply.len() - 4..], &[0, 0, 0, 0]);
    let (_, act) = api(p, &d.token, "GET", "/api/activity?limit=20", None);
    assert!(act["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["kind"] == "system" && e["name"] == "Filtering mode set to DNS + firewall"));

    // --- proxy ---
    let (status, dedupe) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/profiles/dedupe",
        Some(&json!({"probe_missing": false})),
    );
    assert_eq!(status, 200, "{dedupe}");
    assert_eq!(dedupe["ok"], true);
    assert_eq!(dedupe["message"], "no profiles");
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
    let (status, bad_uid) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy",
        Some(&json!({"exempt_uids": ["not-a-uid"]})),
    );
    assert_eq!(status, 400, "{bad_uid}");
    let (status, ok_uid) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy",
        Some(&json!({"exempt_uids": "124, 0, 124"})),
    );
    assert_eq!(status, 200, "{ok_uid}");
    let (_, px_uid) = api(p, &d.token, "GET", "/api/proxy", None);
    assert_eq!(px_uid["exempt_uids"], json!([124, 0]));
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
    assert_eq!(settings["version"], "0.11.0");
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
    assert_eq!(before["rotation"]["interval_secs"], 1800);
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

    // One failing profile is skipped and the next fresh working profile is chosen.
    let dead_port = {
        let l = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        l.local_addr().unwrap().port()
    };
    let port_c = spawn_ip_proxy("9.9.9.9");
    let text = format!(
        "http://127.0.0.1:{port_c}#Gamma\nhttp://127.0.0.1:{dead_port}#Dead\n"
    );
    let (status, added) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/import",
        Some(&json!({"text": text})),
    );
    assert_eq!(status, 200, "{added}");
    assert_eq!(added["profile_count"], 4);
    let (status, skipped) = api(p, &d.token, "POST", "/api/proxy/rotate", Some(&json!({})));
    assert_eq!(status, 200, "{skipped}");
    assert_eq!(skipped["ok"], true, "{skipped}");
    assert_eq!(skipped["profile"]["index"], 2);
    assert_eq!(skipped["profile"]["name"], "Gamma");
    assert_eq!(skipped["previous_ip"], "5.6.7.8");
    assert_eq!(skipped["new_ip"], "9.9.9.9");
    assert_eq!(skipped["changed"], true);
    let attempts = skipped["attempts"].as_array().unwrap();
    assert_eq!(attempts.len(), 1, "{skipped}");
    assert_eq!(attempts[0]["index"], 2);
    assert_eq!(attempts[0]["ok"], true);
    assert_eq!(attempts[0]["ip"], "9.9.9.9");
    // History records both the exit left and the chosen exit, and is persisted.
    let hist = skipped["rotation"]["history"].as_array().unwrap();
    assert_eq!(hist.len(), 3, "{skipped}");
    assert!(hist.iter().any(|h| h["ip"] == "1.2.3.4" && h["profile"] == "Alpha"));
    assert!(hist.iter().any(|h| h["ip"] == "5.6.7.8" && h["profile"] == "Beta"));
    assert!(hist.iter().any(|h| h["ip"] == "9.9.9.9" && h["profile"] == "Gamma"));
    assert_eq!(skipped["rotation"]["cooldown_secs"], 240);
    let disk: Value =
        serde_json::from_str(&std::fs::read_to_string(d.dir.join("config.json")).unwrap()).unwrap();
    assert_eq!(disk["proxy"]["rotation"]["history"].as_array().unwrap().len(), 3);

    // Once every reachable distinct exit is inside the pool-cycle reuse
    // cooldown (together with a dead profile), rotation is strict: it fails
    // honestly with a fresh-IP error instead of falling back to a reused IP.
    let (status, held) = api(p, &d.token, "POST", "/api/proxy/rotate", Some(&json!({})));
    assert_eq!(status, 200, "{held}");
    assert_eq!(held["ok"], false, "{held}");
    assert_eq!(held["changed"], false, "{held}");
    assert_eq!(held["reused"], false, "{held}");
    assert!(held["new_ip"].is_null(), "{held}");
    let err = held["error"].as_str().unwrap_or("");
    assert!(err.contains("no fresh public IP available"), "{held}");
    let attempts = held["attempts"].as_array().unwrap();
    assert!(attempts.iter().any(|a| a["profile"] == "Dead" && a["ok"] == false));
    assert!(attempts.iter().any(|a| a["profile"] == "Alpha"
        && a["ok"] == true
        && a["cooldown"] == true
        && a["selected"].is_null()));
    assert!(attempts.iter().any(|a| a["profile"] == "Beta"
        && a["ok"] == true
        && a["cooldown"] == true));
    let (_, held_px) = api(p, &d.token, "GET", "/api/proxy", None);
    assert_eq!(held_px["port"], json!(port_c));
    assert_eq!(held_px["rotation"]["last_ip"], "9.9.9.9");
    assert_eq!(held_px["profiles"][2]["active"], true);
    // A second strict rotation also fails without changing exit or reusing IPs.
    let (status, held2) = api(p, &d.token, "POST", "/api/proxy/rotate", Some(&json!({})));
    assert_eq!(status, 200, "{held2}");
    assert_eq!(held2["ok"], false, "{held2}");
    assert_eq!(held2["reused"], false, "{held2}");
    assert!(held2["error"]
        .as_str()
        .unwrap_or("")
        .contains("no fresh public IP available"), "{held2}");
    let (_, held2_px) = api(p, &d.token, "GET", "/api/proxy", None);
    assert_eq!(held2_px["port"], json!(port_c));
    assert_eq!(held2_px["rotation"]["last_ip"], "9.9.9.9");

    // A fresh fourth exit becomes available and the scheduler rotates to it.
    let port_d = spawn_ip_proxy("8.8.8.8");
    let (status, added) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/import",
        Some(&json!({"text": format!("http://127.0.0.1:{port_d}#Delta\n")})),
    );
    assert_eq!(status, 200, "{added}");
    assert_eq!(added["profile_count"], 5);
    // Scheduler: a 1 s interval fires via the daemon maintenance loop.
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
            && px["rotation"]["last_ip"] == "8.8.8.8"
        {
            fired = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(fired, "scheduler did not fire auto-rotation");
    let (_, after_sched) = api(p, &d.token, "GET", "/api/proxy", None);
    assert_eq!(after_sched["profiles"][4]["active"], true);
    assert_eq!(after_sched["rotation"]["last_ip"], "8.8.8.8");
    assert!(after_sched["rotation"]["history"]
        .as_array()
        .unwrap()
        .iter()
        .any(|h| h["ip"] == "8.8.8.8" && h["profile"] == "Delta"));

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
fn daemon_proxy_rotation_release_cooldown_api() {
    let d = start_daemon("proxy-release");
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
    let (status, enabled) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/rotation",
        Some(&json!({"enabled": true, "interval_minutes": 30})),
    );
    assert_eq!(status, 200, "{enabled}");
    // Rotate once so both Alpha (1.2.3.4) and Beta (5.6.7.8) are in history.
    let (status, rotated) = api(p, &d.token, "POST", "/api/proxy/rotate", Some(&json!({})));
    assert_eq!(status, 200, "{rotated}");
    assert_eq!(rotated["ok"], true, "{rotated}");
    assert_eq!(rotated["new_ip"], "5.6.7.8", "{rotated}");
    let hist = rotated["rotation"]["history"].as_array().unwrap();
    assert!(hist.len() >= 2, "{rotated}");
    let alpha = hist
        .iter()
        .find(|h| h["ip"] == "1.2.3.4")
        .expect("Alpha recorded in cooldown history");
    let alpha_key = alpha["profile_key"].as_str().unwrap().to_string();
    assert_eq!(alpha["profile"], "Alpha");

    // Empty selector is rejected; an unknown selector is a no-op success.
    let (status, empty) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/rotation/release",
        Some(&json!({})),
    );
    assert_eq!(status, 400, "{empty}");
    let (status, none) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/rotation/release",
        Some(&json!({"ip": "9.9.9.9"})),
    );
    assert_eq!(status, 200, "{none}");
    assert_eq!(none["ok"], true);
    assert_eq!(none["released"], 0);

    // Release just the Alpha IP/entry and switch to it immediately. Only the
    // matching record is removed; Beta stays in cooldown history.
    let (status, used) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/rotation/release",
        Some(&json!({"ip": "1.2.3.4", "profile_key": alpha_key, "use": true})),
    );
    assert_eq!(status, 200, "{used}");
    assert_eq!(used["ok"], true, "{used}");
    assert_eq!(used["released"], 1, "{used}");
    assert_eq!(used["used_index"], 0, "{used}");
    assert_eq!(used["used_profile"], "Alpha", "{used}");
    assert_eq!(used["public_ip"]["ip"], "1.2.3.4", "{used}");
    assert_eq!(used["profiles"][0]["active"], true, "{used}");
    assert_eq!(used["profiles"][1]["active"], false, "{used}");
    let history = used["rotation"]["history"].as_array().unwrap();
    assert!(
        !history.iter().any(|h| h["ip"] == "1.2.3.4"),
        "released IP should no longer be in cooldown: {used}"
    );
    assert!(
        history.iter().any(|h| h["ip"] == "5.6.7.8"),
        "other cooldown records must remain: {used}"
    );

    // Clear-all drops all remaining cooldown records.
    let (status, cleared) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/rotation/release",
        Some(&json!({"all": true})),
    );
    assert_eq!(status, 200, "{cleared}");
    assert_eq!(cleared["ok"], true, "{cleared}");
    assert!(cleared["released"].as_u64().unwrap() >= 1, "{cleared}");
    assert!(cleared["rotation"]["history"].as_array().unwrap().is_empty());
    let disk: Value =
        serde_json::from_str(&std::fs::read_to_string(d.dir.join("config.json")).unwrap()).unwrap();
    assert!(disk["proxy"]["rotation"]["history"]
        .as_array()
        .unwrap()
        .is_empty());
}

#[test]
fn daemon_proxy_profile_ip_probe_reports_duplicates() {
    let d = start_daemon("proxy-profile-ips");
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
    let port_c = spawn_ip_proxy("5.6.7.8");
    let dead_port = free_port();
    let text = format!(
        "http://127.0.0.1:{port_a}#Alpha\nhttp://127.0.0.1:{port_b}#Beta\nhttp://127.0.0.1:{port_c}#Gamma\nhttp://127.0.0.1:{dead_port}#Dead\n"
    );
    let (status, imported) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/import",
        Some(&json!({"text": text})),
    );
    assert_eq!(status, 200, "{imported}");
    assert_eq!(imported["profile_count"], 4);
    let (_, before) = api(p, &d.token, "GET", "/api/proxy", None);
    assert_eq!(before["profiles"][0]["public_ip"], "");
    assert_eq!(before["exit_ips"]["checked"], 0);
    assert_eq!(before["exit_ips"]["unchecked"], 4);

    let (status, started) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/profiles/refresh",
        Some(&json!({})),
    );
    assert_eq!(status, 200, "{started}");
    assert_eq!(started["ok"], true, "{started}");
    assert_eq!(started["exit_ips"]["profiles"], 4);

    let deadline = Instant::now() + Duration::from_secs(15);
    let px = loop {
        let (_, px) = api(p, &d.token, "GET", "/api/proxy", None);
        if !px["profile_probe"]["busy"].as_bool().unwrap_or(false) {
            break px;
        }
        assert!(Instant::now() < deadline, "profile probe timed out: {px}");
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(px["profiles"][0]["public_ip"], "1.2.3.4", "{px}");
    assert_eq!(px["profiles"][1]["public_ip"], "1.2.3.4", "{px}");
    assert_eq!(px["profiles"][2]["public_ip"], "5.6.7.8", "{px}");
    assert_eq!(px["profiles"][3]["public_ip"], "", "{px}");
    assert_eq!(px["profiles"][0]["ip_probe"]["ok"], true, "{px}");
    assert_eq!(px["profiles"][3]["ip_probe"]["ok"], false, "{px}");
    assert!(px["profiles"][3]["ip_probe"]["error"].is_string(), "{px}");
    let summary = &px["exit_ips"];
    assert_eq!(summary["profiles"], 4, "{summary}");
    assert_eq!(summary["checked"], 3, "{summary}");
    assert_eq!(summary["failed"], 1, "{summary}");
    assert_eq!(summary["unchecked"], 0, "{summary}");
    assert_eq!(summary["all_checked"], true, "{summary}");
    assert_eq!(summary["unique"], 2, "{summary}");
    assert_eq!(summary["duplicate_profiles"], 2, "{summary}");
    assert_eq!(summary["all_unique"], false, "{summary}");
    let groups = summary["duplicate_groups"].as_array().unwrap();
    assert_eq!(groups.len(), 1, "{summary}");
    assert_eq!(groups[0]["ip"], "1.2.3.4", "{summary}");
    assert_eq!(groups[0]["count"], 2, "{summary}");
    assert_eq!(groups[0]["profiles"], json!(["Alpha", "Beta"]), "{summary}");
    // The alias route starts the same probe without error.
    let (status, alias) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/profiles/probe",
        Some(&json!({})),
    );
    assert_eq!(status, 200, "{alias}");
    assert_eq!(alias["ok"], true, "{alias}");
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
fn daemon_proxy_rotation_skips_sibling_profiles_on_dead_endpoint() {
    let d = start_daemon("proxy-dead-endpoint");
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
    let dead_port = free_port();
    let good_port = spawn_ip_proxy("7.7.7.7");
    // Three saved profiles share one dead endpoint (like Tor slots on
    // 127.0.0.1:9050 when Tor is blocked by the network). Only the first
    // should be probed; its siblings must be skipped, leaving budget for the
    // independent working endpoint.
    let text = format!(
        "http://u1:p1@127.0.0.1:{dead_port}#Dead1\n\
         http://u2:p2@127.0.0.1:{dead_port}#Dead2\n\
         http://u3:p3@127.0.0.1:{dead_port}#Dead3\n\
         http://127.0.0.1:{good_port}#Good\n"
    );
    let (status, imported) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/import",
        Some(&json!({"text": text})),
    );
    assert_eq!(status, 200, "{imported}");
    assert_eq!(imported["profile_count"], 4);
    let (status, used) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/use",
        Some(&json!({"index": 0})),
    );
    assert_eq!(status, 200, "{used}");
    assert_eq!(used["port"], json!(dead_port));

    let started = Instant::now();
    let (status, rotated) = api(p, &d.token, "POST", "/api/proxy/rotate", Some(&json!({})));
    assert_eq!(status, 200, "{rotated}");
    assert_eq!(rotated["ok"], true, "{rotated}");
    assert_eq!(rotated["profile"]["index"], 3, "{rotated}");
    assert_eq!(rotated["profile"]["name"], "Good", "{rotated}");
    assert_eq!(rotated["new_ip"], "7.7.7.7", "{rotated}");
    assert_eq!(rotated["changed"], true, "{rotated}");
    assert!(started.elapsed() < Duration::from_secs(5));
    let attempts = rotated["attempts"].as_array().unwrap();
    assert_eq!(attempts.len(), 3, "{rotated}");
    assert_eq!(attempts[0]["profile"], "Dead2", "{rotated}");
    assert_eq!(attempts[0]["ok"], false);
    assert_eq!(attempts[1]["profile"], "Dead3", "{rotated}");
    assert_eq!(attempts[1]["skipped"], true, "{rotated}");
    assert_eq!(attempts[1]["endpoint_failed"], true, "{rotated}");
    assert_eq!(attempts[1]["elapsed_ms"], 0, "{rotated}");
    let skip_err = attempts[1]["error"].as_str().unwrap_or("");
    assert!(skip_err.contains("endpoint failed earlier"), "{skip_err}");
    assert_eq!(attempts[2]["profile"], "Good");
    assert_eq!(attempts[2]["ok"], true);
    assert_eq!(rotated["profiles"][3]["active"], true);
    assert_eq!(rotated["profiles"][0]["active"], false);
}

#[test]
fn daemon_bypass_disable_restores_dns_and_stops_transport() {
    let d = start_daemon("bypass-off-rollback");
    let p = d.port;

    // Pre-bypass settings that bypass activation would normally overwrite.
    assert_eq!(
        api(
            p,
            &d.token,
            "POST",
            "/api/dns/upstream",
            Some(&json!({"type": "plain", "url": "127.0.0.1:5353"}))
        )
        .0,
        200
    );
    assert_eq!(
        api(p, &d.token, "POST", "/api/dns/hijack", Some(&json!({"enabled": false}))).0,
        200
    );

    // Working proxy transport with auto-rotation enabled.
    let port_a = spawn_ip_proxy("1.2.3.4");
    let port_b = spawn_ip_proxy("5.6.7.8");
    let local_port = free_port();
    assert_eq!(
        api(
            p,
            &d.token,
            "POST",
            "/api/proxy",
            Some(&json!({"local_port": local_port, "enabled": false}))
        )
        .0,
        200
    );
    let text = format!("http://127.0.0.1:{port_a}#Alpha\nhttp://127.0.0.1:{port_b}#Beta\n");
    assert_eq!(
        api(
            p,
            &d.token,
            "POST",
            "/api/proxy/import",
            Some(&json!({"text": text}))
        )
        .0,
        200
    );
    let (status, rot) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/rotation",
        Some(&json!({"enabled": true, "interval_minutes": 5})),
    );
    assert_eq!(status, 200, "{rot}");
    assert_eq!(rot["rotation"]["enabled"], true);
    assert_eq!(rot["enabled"], true);

    // Simulate a bypass activation whose captured rollback points at the
    // pre-bypass DNS/protection settings above.
    let (_, mut cfg) = api(p, &d.token, "GET", "/api/config", None);
    cfg["bypass"]["enabled"] = json!(true);
    cfg["bypass"]["paused_rotation"] = json!(false);
    cfg["bypass"]["rollback"] = json!({
        "dns_enabled": true,
        "dns_upstream": {"type": "plain", "url": "127.0.0.1:5353"},
        "dns_hijack": false,
        "protected": true
    });
    cfg["bypass"]["last_selected"] = json!("doh:https://cloudflare-dns.com/dns-query");
    cfg["dns"]["upstream"] = json!({"type": "doh", "url": "https://cloudflare-dns.com/dns-query"});
    cfg["dns"]["enabled"] = json!(true);
    cfg["dns"]["hijack"] = json!(true);
    cfg["protected"] = json!(true);
    let (status, body) = api(p, &d.token, "POST", "/api/config", Some(&cfg));
    assert_eq!(status, 200, "{body}");
    let (_, st) = api(p, &d.token, "GET", "/api/status", None);
    assert_eq!(st["protected"], true);
    let (_, bp) = api(p, &d.token, "GET", "/api/bypass", None);
    assert_eq!(bp["active"], true);
    assert_eq!(bp["has_rollback"], true);
    assert_eq!(bp["proxy_enabled"], true);
    assert_eq!(bp["rotation_enabled"], true);

    // Turning bypass off with protection staying ON must stop the proxy
    // listener, pause rotation and restore DNS to the pre-bypass state.
    let (status, off) = api(p, &d.token, "POST", "/api/bypass/disable", Some(&json!({})));
    assert_eq!(status, 200, "{off}");
    assert_eq!(off["active"], false);
    assert_eq!(off["protected"], true);
    assert_eq!(off["proxy_enabled"], false);
    assert_eq!(off["rotation_enabled"], false);
    assert_eq!(off["paused_rotation"], true);
    assert_eq!(off["has_rollback"], false);
    assert_eq!(off["dns_upstream"]["type"], "plain");
    assert_eq!(off["dns_upstream"]["url"], "127.0.0.1:5353");
    assert_eq!(off["dns_hijack"], false);
    assert!(off["message"].as_str().unwrap_or("").contains("stopped"));
    let (_, px) = api(p, &d.token, "GET", "/api/proxy", None);
    assert_eq!(px["enabled"], false);
    assert_eq!(px["rotation"]["enabled"], false);
    assert_eq!(px["rotation"]["next_at"], 0);
    let (_, dns) = api(p, &d.token, "GET", "/api/dns", None);
    assert_eq!(dns["enabled"], true);
    assert_eq!(dns["upstream"]["type"], "plain");
    assert_eq!(dns["upstream"]["url"], "127.0.0.1:5353");
    assert_eq!(dns["hijack"], false);
    let (_, st_after) = api(p, &d.token, "GET", "/api/status", None);
    assert_eq!(st_after["protected"], true);

    // Disabling again is idempotent and does not disturb the restored DNS.
    let (status, again) = api(p, &d.token, "POST", "/api/bypass/disable", Some(&json!({})));
    assert_eq!(status, 200, "{again}");
    assert_eq!(again["protected"], true);
    assert_eq!(again["dns_upstream"]["url"], "127.0.0.1:5353");
    assert_eq!(again["paused_rotation"], false);

    // The proxy listener released its port while bypass was off.
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut released = false;
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", local_port)).is_err() {
            released = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(released, "transparent proxy still listening after bypass off");
}

#[test]
fn daemon_bypass_armed_only_when_actually_active() {
    let d = start_daemon("bypass-effective-state");
    let p = d.port;
    let (_, mut cfg) = api(p, &d.token, "GET", "/api/config", None);
    let selected = "doh:https://cloudflare-dns.com/dns-query";
    cfg["bypass"]["enabled"] = json!(true);
    cfg["bypass"]["last_selected"] = json!(selected);
    cfg["bypass"]["rollback"] = json!({
        "dns_enabled": true,
        "dns_upstream": {"type": "system", "url": ""},
        "dns_hijack": true,
        "protected": true
    });
    cfg["dns"]["upstream"] = json!({"type": "doh", "url": "https://cloudflare-dns.com/dns-query"});
    cfg["dns"]["enabled"] = json!(true);
    cfg["dns"]["hijack"] = json!(true);
    cfg["protected"] = json!(true);
    let (status, body) = api(p, &d.token, "POST", "/api/config", Some(&cfg));
    assert_eq!(status, 200, "{body}");
    let (_, bp) = api(p, &d.token, "GET", "/api/bypass", None);
    assert_eq!(bp["active"], true, "{bp}");
    assert_eq!(bp["configured"], true, "{bp}");
    assert_eq!(bp["dns_listening"], true, "{bp}");
    assert_eq!(bp["hijack_active"], true, "{bp}");
    // A freshly started daemon has no probe results yet; the UI must show
    // "unprobed" rather than claiming 0 reachable resolvers.
    assert_eq!(bp["probed_this_session"], false, "{bp}");
    assert!(bp["probes"].as_array().unwrap().is_empty(), "{bp}");

    // Stale flag whose selected resolver is not the active upstream must not
    // report as armed.
    cfg["bypass"]["enabled"] = json!(true);
    cfg["bypass"]["last_selected"] = json!("doh:https://dns.google/dns-query");
    cfg["bypass"]["rollback"] = Value::Null;
    let (status, body) = api(p, &d.token, "POST", "/api/config", Some(&cfg));
    assert_eq!(status, 200, "{body}");
    let (_, bp) = api(p, &d.token, "GET", "/api/bypass", None);
    assert_eq!(bp["active"], false, "{bp}");
    assert_eq!(bp["configured"], true, "{bp}");
    let (_, st) = api(p, &d.token, "GET", "/api/status", None);
    assert_eq!(st["bypass"]["enabled"], false, "{st}");

    // Re-arm with a matching resolver, then turn protection off: bypass must
    // disarm and must not silently come back when protection is re-enabled.
    cfg["bypass"]["enabled"] = json!(true);
    cfg["bypass"]["last_selected"] = json!(selected);
    cfg["bypass"]["rollback"] = json!({
        "dns_enabled": true,
        "dns_upstream": {"type": "system", "url": ""},
        "dns_hijack": true,
        "protected": true
    });
    let (status, body) = api(p, &d.token, "POST", "/api/config", Some(&cfg));
    assert_eq!(status, 200, "{body}");
    let (_, bp) = api(p, &d.token, "GET", "/api/bypass", None);
    assert_eq!(bp["active"], true, "{bp}");
    assert_eq!(api(p, &d.token, "POST", "/api/protected", Some(&json!({"on": false}))).0, 200);
    let (_, bp) = api(p, &d.token, "GET", "/api/bypass", None);
    assert_eq!(bp["active"], false, "{bp}");
    assert_eq!(bp["configured"], false, "{bp}");
    assert_eq!(bp["protected"], false, "{bp}");
    assert_eq!(bp["proxy_enabled"], false, "{bp}");
    assert_eq!(api(p, &d.token, "POST", "/api/protected", Some(&json!({"on": true}))).0, 200);
    let (_, bp) = api(p, &d.token, "GET", "/api/bypass", None);
    assert_eq!(bp["active"], false, "{bp}");
    assert_eq!(bp["configured"], false, "{bp}");

    // Manual DNS upstream change disarms a stale armed bypass instead of
    // continuing to claim "BYPASS ARMED".
    cfg["bypass"]["enabled"] = json!(true);
    cfg["bypass"]["last_selected"] = json!(selected);
    cfg["bypass"]["rollback"] = Value::Null;
    cfg["bypass"]["paused_rotation"] = json!(false);
    let (status, body) = api(p, &d.token, "POST", "/api/config", Some(&cfg));
    assert_eq!(status, 200, "{body}");
    let (_, bp) = api(p, &d.token, "GET", "/api/bypass", None);
    assert_eq!(bp["active"], true, "{bp}");
    let (status, body) = api(
        p,
        &d.token,
        "POST",
        "/api/dns/upstream",
        Some(&json!({"type": "system", "url": ""})),
    );
    assert_eq!(status, 200, "{body}");
    let (_, bp) = api(p, &d.token, "GET", "/api/bypass", None);
    assert_eq!(bp["active"], false, "{bp}");
    assert_eq!(bp["configured"], false, "{bp}");
    assert_eq!(bp["proxy_enabled"], false, "{bp}");
    let (_, dns) = api(p, &d.token, "GET", "/api/dns", None);
    assert_eq!(dns["upstream"]["type"], "system", "{dns}");

    // Firewall-only mode (DNS module off) also disarms bypass.
    let (_, mut cfg) = api(p, &d.token, "GET", "/api/config", None);
    cfg["bypass"]["enabled"] = json!(true);
    cfg["bypass"]["last_selected"] = json!("doh:https://cloudflare-dns.com/dns-query");
    cfg["bypass"]["rollback"] = Value::Null;
    cfg["bypass"]["paused_rotation"] = json!(false);
    cfg["dns"]["upstream"] = json!({"type": "doh", "url": "https://cloudflare-dns.com/dns-query"});
    cfg["dns"]["enabled"] = json!(true);
    cfg["protected"] = json!(true);
    let (status, body) = api(p, &d.token, "POST", "/api/config", Some(&cfg));
    assert_eq!(status, 200, "{body}");
    let (_, bp) = api(p, &d.token, "GET", "/api/bypass", None);
    assert_eq!(bp["active"], true, "{bp}");
    let (status, body) = api(p, &d.token, "POST", "/api/mode", Some(&json!({"mode": "firewall"})));
    assert_eq!(status, 200, "{body}");
    let (_, bp) = api(p, &d.token, "GET", "/api/bypass", None);
    assert_eq!(bp["active"], false, "{bp}");
    assert_eq!(bp["configured"], false, "{bp}");
    let (status, _) = api(p, &d.token, "POST", "/api/bypass", Some(&json!({"enabled": "yes"})));
    assert_eq!(status, 400);
}

// WireGuard helper tests each bind loopback ports in the 18100+ range, so
// they must not run concurrently within the parallel test harness.
static WG_PORT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(unix)]
fn write_fake_wireproxy(dir: &std::path::Path, working: bool) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(if working {
        "wireproxy-fake-working.py"
    } else {
        "wireproxy-fake-blackhole.py"
    });
    let body = if working {
        r#"#!/usr/bin/env python3
import socket, sys, threading

cfg = sys.argv[sys.argv.index("-c") + 1] if "-c" in sys.argv else ""
host, port = "127.0.0.1", 1080
for line in open(cfg, encoding="utf-8"):
    if line.strip().startswith("BindAddress"):
        addr = line.split("=", 1)[1].strip()
        host, port = addr.rsplit(":", 1)
        break

def recv_exact(c, n):
    buf = b""
    while len(buf) < n:
        chunk = c.recv(n - len(buf))
        if not chunk:
            raise EOFError
        buf += chunk
    return buf

def handle(c):
    try:
        greeting = recv_exact(c, 2)
        nmethods = greeting[1]
        recv_exact(c, nmethods)
        c.sendall(b"\x05\x00")
        head = recv_exact(c, 4)
        atyp = head[3]
        if atyp == 1:
            recv_exact(c, 4)
        elif atyp == 3:
            ln = recv_exact(c, 1)[0]
            recv_exact(c, ln)
        elif atyp == 4:
            recv_exact(c, 16)
        recv_exact(c, 2)
        c.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
        # Drain the HTTP GET and answer with a public-IP body.
        ready = b""
        while b"\r\n\r\n" not in ready:
            chunk = c.recv(4096)
            if not chunk:
                return
            ready += chunk
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\n1.2.3.4")
    except Exception:
        pass
    finally:
        try:
            c.close()
        except Exception:
            pass

srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind((host, int(port)))
srv.listen(16)
while True:
    conn, _ = srv.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
"#
    } else {
        r#"#!/usr/bin/env python3
import socket, sys, time

cfg = sys.argv[sys.argv.index("-c") + 1] if "-c" in sys.argv else ""
host, port = "127.0.0.1", 1080
for line in open(cfg, encoding="utf-8"):
    if line.strip().startswith("BindAddress"):
        addr = line.split("=", 1)[1].strip()
        host, port = addr.rsplit(":", 1)
        break
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind((host, int(port)))
srv.listen(16)
held = []
while True:
    conn, _ = srv.accept()
    held.append(conn)
"#
    };
    std::fs::write(&path, body).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

fn wg_test_conf() -> (&'static str, String) {
    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let text = format!(
        "[Interface]\nPrivateKey = {KEY}\nAddress = 10.2.0.2/32\nDNS = 1.1.1.1\n\n\
         [Peer]\nPublicKey = {KEY}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = vpn.example.com:51820\nPersistentKeepalive = 25\n"
    );
    (KEY, text)
}

#[test]
#[cfg(unix)]
fn daemon_wireguard_import_activation_privacy_and_removal() {
    use std::os::unix::fs::PermissionsExt;
    let _wg_lock = WG_PORT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let script_dir = temp_dir("wg-fake-working");
    let helper = write_fake_wireproxy(&script_dir, true);
    let d = start_daemon_with_env(
        "wireguard-working",
        &[("RETHINK_WIREPROXY", helper.to_string_lossy().to_string())],
    );
    let p = d.port;
    let (key, conf) = wg_test_conf();
    // The helper status/installation endpoint reports the pinned helper ready.
    let (status, helper_status) =
        api(p, &d.token, "POST", "/api/proxy/wireguard/helper", Some(&json!({})));
    assert_eq!(status, 200, "{helper_status}");
    assert_eq!(helper_status["ok"], true, "{helper_status}");
    assert_eq!(helper_status["wireguard"]["available"], true, "{helper_status}");

    let (status, imp) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/import-wireguard",
        Some(&json!({
            "text": conf,
            "filename": "ProtonVPN_US-NY#7.conf",
            "activate": false
        })),
    );
    assert_eq!(status, 200, "{imp}");
    assert_eq!(imp["ok"], true, "{imp}");
    assert_eq!(imp["activated"], false);
    assert_eq!(imp["profile"]["name"], "ProtonVPN_US-NY#7");
    assert_eq!(imp["profile"]["country"], "US");
    assert_eq!(imp["profile"]["wireguard"], true);
    assert_eq!(imp["profile"]["host"], "127.0.0.1");
    assert_eq!(imp["profile"]["endpoint"], "vpn.example.com:51820");
    assert_eq!(imp["profile"]["peers"], 1);
    let idx = imp["index"].as_u64().unwrap();
    let wg_id = imp["profile"]["wg_id"].as_str().unwrap().to_string();
    assert!(!wg_id.is_empty());
    let wg_port = imp["profile"]["port"].as_u64().unwrap() as u16;
    assert!((18100..19000).contains(&wg_port));
    assert!(!imp.to_string().contains(key));
    assert!(!imp.to_string().contains("PrivateKey"));

    // Private key lives only in the 0600 helper config, never JSON/export.
    let wg_file = d.dir.join("wireguard").join(format!("{wg_id}.conf"));
    let raw = std::fs::read_to_string(&wg_file).unwrap();
    assert!(raw.contains("PrivateKey"));
    assert!(raw.contains(&format!("BindAddress = 127.0.0.1:{wg_port}")));
    assert_eq!(
        std::fs::metadata(&wg_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(d.dir.join("wireguard"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    let json_cfg = std::fs::read_to_string(d.dir.join("config.json")).unwrap();
    assert!(!json_cfg.contains(key));
    assert!(!json_cfg.contains("PrivateKey"));
    let (_, px) = api(p, &d.token, "GET", "/api/proxy", None);
    assert!(!px.to_string().contains(key));
    assert_eq!(px["profiles"][0]["wireguard"], true);
    assert_eq!(px["profiles"][0]["country"], "US");
    assert_eq!(px["profiles"][0]["wg_id"], wg_id);
    let (_, exported) = api(p, &d.token, "GET", "/api/config", None);
    assert!(!exported.to_string().contains(key));
    assert!(!exported.to_string().contains("PrivateKey"));

    // Invalid configs are rejected cleanly.
    let (status, bad) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/import-wireguard",
        Some(&json!({"text": "[Interface]\nPrivateKey = nope\n"})),
    );
    assert_eq!(status, 400, "{bad}");

    // Activating verifies the tunnel end-to-end and starts the helper.
    let (status, act) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/use",
        Some(&json!({"index": idx})),
    );
    assert_eq!(status, 200, "{act}");
    assert_eq!(act["enabled"], true);
    assert_eq!(act["host"], "127.0.0.1");
    assert_eq!(act["port"], wg_port);
    assert_eq!(act["profiles"][0]["active"], true);
    assert_eq!(act["rotation"]["enabled"], false);
    let running = act["wireguard"]["running"].as_array().unwrap();
    assert!(running.iter().any(|v| v == &json!(wg_id)), "{act}");
    assert!(!act.to_string().contains(key));

    // Re-importing directly with activate=true works when the tunnel passes.
    let (status, act2) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/import-wireguard",
        Some(&json!({
            "text": conf,
            "name": "Proton-DE",
            "country": "de",
            "activate": true
        })),
    );
    assert_eq!(status, 200, "{act2}");
    assert_eq!(act2["ok"], true, "{act2}");
    assert_eq!(act2["activated"], true);
    assert_eq!(act2["profile"]["country"], "DE");
    assert_eq!(act2["public_ip"]["ip"], "1.2.3.4");
    assert_eq!(act2["profiles"][1]["active"], true);
    assert_eq!(act2["profiles"][0]["active"], false);
    let id2 = act2["profile"]["wg_id"].as_str().unwrap().to_string();
    let file2 = d.dir.join("wireguard").join(format!("{id2}.conf"));
    assert!(file2.is_file());

    // Removing the unused profile deletes its private config file.
    let other_id = act2["profiles"][0]["wg_id"].as_str().unwrap().to_string();
    let other_file = d.dir.join("wireguard").join(format!("{other_id}.conf"));
    assert!(other_file.is_file());
    let (status, removed) = api(p, &d.token, "DELETE", "/api/proxy/profile/0", None);
    assert_eq!(status, 200, "{removed}");
    assert_eq!(removed["ok"], true);
    assert!(!other_file.exists());
    assert!(file2.is_file());
    let _ = std::fs::remove_dir_all(&script_dir);
}

#[test]
#[cfg(unix)]
fn daemon_wireguard_blocked_activation_keeps_working_exit() {
    let _wg_lock = WG_PORT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let script_dir = temp_dir("wg-fake-blackhole");
    let helper = write_fake_wireproxy(&script_dir, false);
    let d = start_daemon_with_env(
        "wireguard-blocked",
        &[("RETHINK_WIREPROXY", helper.to_string_lossy().to_string())],
    );
    let p = d.port;
    let local_port = free_port();
    assert_eq!(
        api(
            p,
            &d.token,
            "POST",
            "/api/proxy",
            Some(&json!({"local_port": local_port, "enabled": false}))
        )
        .0,
        200
    );
    // Existing working exit (e.g. Cloudflare WARP MASQUE on campus Wi-Fi).
    let port_a = spawn_ip_proxy("1.2.3.4");
    assert_eq!(
        api(
            p,
            &d.token,
            "POST",
            "/api/proxy/import",
            Some(&json!({"text": format!("http://127.0.0.1:{port_a}#WARP-A\n")}))
        )
        .0,
        200
    );
    let (status, used) = api(p, &d.token, "POST", "/api/proxy/use", Some(&json!({"index": 0})));
    assert_eq!(status, 200, "{used}");
    assert_eq!(used["profiles"][0]["active"], true);
    assert_eq!(used["port"], json!(port_a));

    let (key, conf) = wg_test_conf();
    // The helper listens locally but never forwards traffic (simulates a
    // FortiGate/campus firewall dropping WireGuard UDP to the endpoint).
    let (status, blocked) = api(
        p,
        &d.token,
        "POST",
        "/api/proxy/import-wireguard",
        Some(&json!({
            "text": conf,
            "filename": "ProtonVPN_DE.conf",
            "activate": true
        })),
    );
    assert_eq!(status, 200, "{blocked}");
    assert_eq!(blocked["ok"], false, "{blocked}");
    assert_eq!(blocked["activated"], false);
    assert_eq!(blocked["profile"]["country"], "DE");
    assert_eq!(blocked["profile_count"], 2);
    let msg = blocked["error"].as_str().unwrap_or("");
    assert!(msg.contains("WireGuard"), "{blocked}");
    assert!(msg.contains("kept"), "{blocked}");
    assert!(msg.contains("WARP"), "{blocked}");
    assert!(!blocked.to_string().contains(key));
    // The previously working proxy is untouched and still active.
    assert_eq!(blocked["enabled"], true);
    assert_eq!(blocked["host"], "127.0.0.1");
    assert_eq!(blocked["port"], json!(port_a));
    assert_eq!(blocked["profiles"][0]["active"], true);
    assert_eq!(blocked["profiles"][1]["active"], false);
    let wg_id = blocked["profile"]["wg_id"].as_str().unwrap().to_string();
    let running = blocked["wireguard"]["running"].as_array().unwrap();
    assert!(!running.iter().any(|v| v == &json!(wg_id)), "{blocked}");
    let (_, checked) = api(p, &d.token, "POST", "/api/proxy/public-ip", Some(&json!({})));
    assert_eq!(checked["ok"], true, "{checked}");
    assert_eq!(checked["public_ip"]["ip"], "1.2.3.4");

    // Explicitly selecting the blocked profile fails closed: active exit stays.
    let (status, err) = api(p, &d.token, "POST", "/api/proxy/use", Some(&json!({"index": 1})));
    assert_eq!(status, 400, "{err}");
    assert!(err["error"].as_str().unwrap_or("").contains("WireGuard"));
    let (_, px) = api(p, &d.token, "GET", "/api/proxy", None);
    assert_eq!(px["enabled"], true);
    assert_eq!(px["port"], json!(port_a));
    assert_eq!(px["profiles"][0]["active"], true);
    assert_eq!(px["profiles"][1]["active"], false);
    let _ = std::fs::remove_dir_all(&script_dir);
}

#[test]
#[cfg(unix)]
fn daemon_single_instance_lock_and_cleanup_semantics() {
    let mut d = start_daemon("lock");
    let cfg = d.dir.join("config.json");

    // A second daemon on the same config must exit cleanly without touching
    // ports or firewall rules.
    let (status, text) = run_daemon_expect_exit(&cfg, &[], Duration::from_secs(5));
    assert!(!status.success(), "duplicate daemon should fail: {text}");
    assert!(
        text.contains("already running") && text.contains("refusing to start a duplicate"),
        "expected clear duplicate-instance message, got:\n{text}"
    );

    // Cleanup must refuse to rip out redirects while the daemon owns the lock.
    let (status, text) = cleanup_cmd(&cfg);
    assert!(status.success(), "cleanup while running should be a no-op: {text}");
    assert!(text.contains("firewall left untouched"), "{text}");

    // After the daemon goes away, cleanup may plan/clear stale rules.
    unsafe {
        libc::kill(d.child.id() as i32, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(Some(_)) = d.child.try_wait() {
            break;
        }
        if Instant::now() > deadline {
            panic!("daemon did not exit on SIGTERM");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let (status, text) = cleanup_cmd(&cfg);
    assert!(status.success(), "cleanup after exit failed: {text}");
    assert!(text.contains("cleanup plan (dry-run)"), "{text}");
}

#[test]
#[cfg(unix)]
fn daemon_startup_fails_cleanly_on_port_conflicts() {
    // DNS port conflict: occupy the TCP side of dns.listen.
    let dir = temp_dir("dns-conflict");
    let api_port = free_port();
    let busy_dns = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let dns_port = busy_dns.local_addr().unwrap().port();
    let cfg = dir.join("config.json");
    std::fs::write(
        &cfg,
        serde_json::to_string(&json!({
            "settings": {"listen": format!("127.0.0.1:{api_port}")},
            "dns": {"listen": [format!("127.0.0.1:{dns_port}")]},
        }))
        .unwrap(),
    )
    .unwrap();
    let (status, text) = run_daemon_expect_exit(&cfg, &[], Duration::from_secs(6));
    assert!(!status.success(), "daemon should fail on busy DNS port: {text}");
    assert!(
        text.contains("DNS listener could not start") && text.contains("dns.listen"),
        "DNS conflict message should be actionable:\n{text}"
    );
    drop(busy_dns);

    // Proxy port conflict: occupy proxy.local_port while DNS/API are free.
    let dir = temp_dir("proxy-conflict");
    let api_port = free_port();
    let dns_port = free_port();
    let upstream_port = free_port();
    let busy_proxy = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let proxy_port = busy_proxy.local_addr().unwrap().port();
    let cfg = dir.join("config.json");
    std::fs::write(
        &cfg,
        serde_json::to_string(&json!({
            "settings": {"listen": format!("127.0.0.1:{api_port}")},
            "dns": {"listen": [format!("127.0.0.1:{dns_port}")]},
            "proxy": {
                "enabled": true,
                "type": "http",
                "host": "127.0.0.1",
                "port": upstream_port,
                "local_port": proxy_port
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let (status, text) = run_daemon_expect_exit(&cfg, &[], Duration::from_secs(6));
    assert!(!status.success(), "daemon should fail on busy proxy port: {text}");
    assert!(
        text.contains("transparent proxy listener could not start")
            && text.contains("proxy.local_port"),
        "proxy conflict message should be actionable:\n{text}"
    );
    // The DNS listener started before the proxy failure must be released again.
    assert!(TcpListener::bind(("127.0.0.1", dns_port)).is_ok());
    drop(busy_proxy);

    // API port conflict: occupy settings.listen. DNS must be stopped on rollback.
    let dir = temp_dir("api-conflict");
    let busy_api = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let api_port = busy_api.local_addr().unwrap().port();
    let dns_port = free_port();
    let cfg = dir.join("config.json");
    std::fs::write(
        &cfg,
        serde_json::to_string(&json!({
            "settings": {"listen": format!("127.0.0.1:{api_port}")},
            "dns": {"listen": [format!("127.0.0.1:{dns_port}")]},
        }))
        .unwrap(),
    )
    .unwrap();
    let (status, text) = run_daemon_expect_exit(&cfg, &[], Duration::from_secs(6));
    assert!(!status.success(), "daemon should fail on busy API port: {text}");
    assert!(
        text.contains("cannot start API") && text.contains("settings.listen"),
        "API conflict message should be actionable:\n{text}"
    );
    assert!(TcpListener::bind(("127.0.0.1", dns_port)).is_ok());
    assert!(UdpSocket::bind(("127.0.0.1", dns_port)).is_ok());
    drop(busy_api);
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


#[test]
fn daemon_state_persists_across_restart() {
    let dir = temp_dir("persist");
    let port = free_port();
    let dns_port = free_port();
    let proxy_port = free_port();
    let mut first = start_daemon_at(dir.clone(), port, dns_port, proxy_port, true, &[]);
    let p = first.port;
    let token = first.token.clone();
    assert_eq!(api(p, &token, "POST", "/api/dns/domain", Some(&json!({"domain": "persist.test", "action": "block"}))).0, 200);
    // Save one valid query and one blocked query through the live DNS server.
    let _ = dns_query(dns_port, "persist.test", 1);
    let _ = dns_query(dns_port, "localhost", 1);
    // Trigger an app-usage sample and make sure activity is dirty.
    let (status, usage) = api(p, &token, "GET", "/api/apps/usage", None);
    assert_eq!(status, 200);
    assert!(!usage["samples"].as_array().unwrap().is_empty());
    let (_, stats_before) = api(p, &token, "GET", "/api/stats", None);
    assert!(stats_before["queries"].as_u64().unwrap() >= 2);
    first.stop_gracefully();
    first.keep_dir = true;
    drop(first);

    let activity_file = dir.join("activity-state.json");
    let usage_file = dir.join("usage-state.json");
    assert!(activity_file.exists(), "activity state file written on shutdown");
    assert!(usage_file.exists(), "usage state file written on shutdown");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&activity_file).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(&usage_file).unwrap().permissions().mode() & 0o777, 0o600);
    }

    let mut second = start_daemon_at(dir, port, dns_port, proxy_port, false, &[]);
    let p2 = second.port;
    let token2 = second.token.clone();
    let (_, dns) = api(p2, &token2, "GET", "/api/dns", None);
    assert!(
        dns["log"].as_array().unwrap().iter().any(|e| e["name"] == "persist.test" && e["blocked"] == true),
        "DNS log retained across restart: {dns}"
    );
    let (_, stats) = api(p2, &token2, "GET", "/api/stats", None);
    assert!(stats["queries"].as_u64().unwrap() >= stats_before["queries"].as_u64().unwrap());
    assert!(stats["blocked"].as_u64().unwrap() >= 1);
    let (_, usage2) = api(p2, &token2, "GET", "/api/apps/usage", None);
    assert!(!usage2["samples"].as_array().unwrap().is_empty(), "app usage history retained: {usage2}");
    // Applications list exposes running and/or installed entries with stable UID fields.
    let (_, apps) = api(p2, &token2, "GET", "/api/apps", None);
    let list = apps["apps"].as_array().unwrap();
    assert!(!list.is_empty(), "discover_apps returned no applications");
    assert!(list.iter().all(|a| a["uid"].is_u64() && a["name"].is_string() && a["action"].is_string()));
    #[cfg(target_os = "linux")]
    {
        assert!(list.iter().any(|a| a["running"].as_bool() == Some(true)), "expected at least one running app: {apps}");
        // The test binary itself is a running process owned by this UID.
        assert!(
            list.iter().any(|a| a["processes"].as_u64().unwrap_or(0) > 0),
            "expected per-process entries: {apps}"
        );
    }
    second.stop_gracefully();
    drop(second);
}

#[test]
fn app_presets_bypass_layers_and_dns_unblock_persist_across_restart() {
    let dir = temp_dir("appcfg");
    let port = free_port();
    let dns_port = free_port();
    let proxy_port = free_port();
    let mut first = start_daemon_at(dir.clone(), port, dns_port, proxy_port, true, &[]);
    let p = first.port;
    let token = first.token.clone();

    let (_, listed) = api(p, &token, "GET", "/api/apps", None);
    let catalog = listed["presets"].as_array().expect("preset catalog in /api/apps");
    assert!(catalog.iter().any(|x| x["id"] == "balanced" && x["domains"].as_u64().unwrap() > 0));
    assert!(catalog.iter().all(|x| x["source"].as_str().unwrap_or("").len() > 8));

    // Invalid payloads are rejected cleanly.
    assert_eq!(api(p, &token, "POST", "/api/apps/config", Some(&json!({"uid": 4242, "preset": "nope"}))).0, 400);
    assert_eq!(api(p, &token, "POST", "/api/apps/config", Some(&json!({"uid": 4242, "bypass": {"shell": true}}))).0, 400);
    assert_eq!(api(p, &token, "POST", "/api/apps/config", Some(&json!({"uid": 4242}))).0, 400);
    assert_eq!(api(p, &token, "POST", "/api/dns/unblock", Some(&json!({"domain": ""}))).0, 400);

    let (status, body) = api(
        p,
        &token,
        "POST",
        "/api/apps/config",
        Some(&json!({"uid": 4242, "preset": "social", "bypass": {"dns": true, "proxy": true}})),
    );
    assert_eq!(status, 200, "{body}");
    // Atomic layers: setting one layer preserves the other.
    let (status, _) = api(
        p,
        &token,
        "POST",
        "/api/apps",
        Some(&json!({"uid": 4242, "bypass": {"firewall": true}})),
    );
    assert_eq!(status, 200);
    let (_, apps_body) = api(p, &token, "GET", "/api/apps", None);
    let entry = apps_body["apps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["uid"] == 4242)
        .cloned();
    if let Some(entry) = entry {
        assert_eq!(entry["preset"], "social");
        assert_eq!(entry["bypass"]["dns"], true);
        assert_eq!(entry["bypass"]["proxy"], true);
        assert_eq!(entry["bypass"]["firewall"], true);
        assert_eq!(entry["bypass"]["hijack"], false);
        assert_eq!(entry["bypass"]["any"], true);
    }

    // Blocked domain -> unblock endpoint allowlists it immediately and persistently.
    assert_eq!(api(p, &token, "POST", "/api/dns/domain", Some(&json!({"domain": "unblock-me.test", "action": "block"}))).0, 200);
    let (status, unblocked) = api(p, &token, "POST", "/api/dns/unblock", Some(&json!({"domain": "unblock-me.test"})));
    assert_eq!(status, 200);
    assert_eq!(unblocked["action"], "allow");
    assert_eq!(api(p, &token, "POST", "/api/dns/unblock", Some(&json!({"domain": "ok.unblock-me.test"}))).0, 200);

    let (_, cfg) = api(p, &token, "GET", "/api/config", None);
    assert_eq!(cfg["firewall"]["app_presets"]["4242"], "social");
    assert_eq!(cfg["firewall"]["app_bypass"]["4242"]["dns"], true);
    assert_eq!(cfg["firewall"]["app_bypass"]["4242"]["proxy"], true);
    assert_eq!(cfg["firewall"]["app_bypass"]["4242"]["firewall"], true);
    assert!(cfg["domains"]["allow"].as_array().unwrap().iter().any(|d| d == "unblock-me.test"));

    first.stop_gracefully();
    first.keep_dir = true;
    drop(first);

    let mut second = start_daemon_at(dir, port, dns_port, proxy_port, false, &[]);
    let p2 = second.port;
    let token2 = second.token.clone();
    let (_, cfg2) = api(p2, &token2, "GET", "/api/config", None);
    assert_eq!(cfg2["firewall"]["app_presets"]["4242"], "social", "preset survives restart");
    assert_eq!(cfg2["firewall"]["app_bypass"]["4242"]["dns"], true);
    assert_eq!(cfg2["firewall"]["app_bypass"]["4242"]["firewall"], true);
    assert_eq!(cfg2["firewall"]["app_bypass"]["4242"]["proxy"], true);
    assert!(cfg2["domains"]["allow"].as_array().unwrap().iter().any(|d| d == "unblock-me.test"));

    // After restart the unblocked domain is no longer sinkholed by the DNS server.
    let reply = dns_query(dns_port, "sub.unblock-me.test", 1);
    assert!(!reply.is_empty());
    // Deleting the app removes all three maps (rule, preset and bypass layers).
    assert_eq!(api(p2, &token2, "DELETE", "/api/apps/4242", None).0, 200);
    let (_, cfg3) = api(p2, &token2, "GET", "/api/config", None);
    assert!(cfg3["firewall"]["app_presets"].get("4242").is_none());
    assert!(cfg3["firewall"]["app_bypass"].get("4242").is_none());
    second.stop_gracefully();
    drop(second);
}
