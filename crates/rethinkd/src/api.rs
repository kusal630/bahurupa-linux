//! Loopback HTTP API + embedded static web UI.

use crate::daemon::Daemon;
use rethink_core::util::secure_eq;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const INDEX_HTML: &str = include_str!("../../../src/rethinkd/ui/index.html");
const APP_JS: &str = include_str!("../../../src/rethinkd/ui/app.js");
const STYLE_CSS: &str = include_str!("../../../src/rethinkd/ui/style.css");
const ICON_SVG: &str = include_str!("../assets/logo.svg");

/// Apply the Bahurupa brand to the embedded legacy web UI assets at serve time.
/// The source files stay untouched (they are shared with the reference Python
/// layout), while every visible brand string and repository link is updated.
fn branded_asset(body: &str) -> String {
    body.replace("Rethink Root", "Bahurupa")
        .replace("rethink-root-linux", "bahurupa-linux")
}

pub struct ApiServer {
    stop: Arc<AtomicBool>,
    addr: std::net::SocketAddr,
    handle: Option<thread::JoinHandle<()>>,
}

impl ApiServer {
    pub fn start(daemon: Arc<Daemon>, listen: &str) -> Result<Self, String> {
        let listener = TcpListener::bind(listen).map_err(|e| format!("bind {listen}: {e}"))?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        // Blocking accept keeps idle CPU at zero and serves requests the
        // instant they arrive (no polling delay on every API call).
        listener.set_nonblocking(false).map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let handle = thread::spawn(move || {
            while !stop_thread.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if stop_thread.load(Ordering::SeqCst) {
                            break;
                        }
                        let daemon = daemon.clone();
                        thread::spawn(move || serve_conn(stream, daemon));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        if stop_thread.load(Ordering::SeqCst) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(20));
                    }
                }
            }
        });
        Ok(Self { stop, addr, handle: Some(handle) })
    }

    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wake the blocking accept with a throwaway loopback connection.
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for ApiServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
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
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn parse_query(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode(k), percent_decode(v));
    }
    map
}

struct Response {
    status: u16,
    content_type: String,
    body: Vec<u8>,
}

impl Response {
    fn json(status: u16, value: Value) -> Self {
        Self {
            status,
            content_type: "application/json; charset=utf-8".into(),
            body: serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec()),
        }
    }
    fn ok(value: Value) -> Self {
        Self::json(200, value)
    }
    fn error(status: u16, message: &str) -> Self {
        Self::json(status, json!({"error": message}))
    }
    fn static_asset(content_type: &str, body: &str) -> Self {
        Self {
            status: 200,
            content_type: content_type.into(),
            body: body.as_bytes().to_vec(),
        }
    }
}

fn serve_conn(mut stream: TcpStream, daemon: Arc<Daemon>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    let head_end = loop {
        match stream.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos;
                }
                if raw.len() > 128 * 1024 {
                    return;
                }
            }
            Err(_) => return,
        }
    };
    let head = String::from_utf8_lossy(&raw[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let Some(request_line) = lines.next() else { return };
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0].to_ascii_uppercase();
    let target = parts[1];
    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let content_length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
        .min(2 * 1024 * 1024);
    let mut body = raw[head_end + 4..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                body.extend_from_slice(&buf[..n]);
                if body.len() > 2 * 1024 * 1024 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    body.truncate(content_length);

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    let response = dispatch(&daemon, &method, path, query, &headers, &body);
    let reason = match response.status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Internal Server Error",
    };
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        response.status,
        reason,
        response.content_type,
        response.body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&response.body);
    let _ = stream.flush();
    if daemon.verbose {
        eprintln!("api: {method} {path} -> {}", response.status);
    }
}

fn is_authed(daemon: &Daemon, headers: &HashMap<String, String>) -> bool {
    let mut token = headers.get("x-auth-token").cloned().unwrap_or_default();
    if token.is_empty() {
        if let Some(cookie) = headers.get("cookie") {
            for part in cookie.split(';') {
                let part = part.trim();
                if let Some((k, v)) = part.split_once('=') {
                    if k == "rethink_token" {
                        token = v.to_string();
                        break;
                    }
                }
            }
        }
    }
    let expected = daemon.token();
    !token.is_empty() && secure_eq(&token, &expected)
}

fn parse_body(body: &[u8]) -> Result<Map<String, Value>, String> {
    if body.is_empty() {
        return Ok(Map::new());
    }
    let text = String::from_utf8_lossy(body);
    if text.trim().is_empty() {
        return Ok(Map::new());
    }
    let value: Value = serde_json::from_str(text.trim()).map_err(|e| format!("invalid JSON: {e}"))?;
    match value {
        Value::Object(map) => Ok(map),
        Value::Null => Ok(Map::new()),
        _ => Err("body must be a JSON object".into()),
    }
}

fn bool_field(payload: &Map<String, Value>, key: &str) -> Option<bool> {
    payload.get(key).map(|v| match v {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_i64().unwrap_or(0) != 0,
        Value::String(s) => !s.is_empty() && s != "false" && s != "0",
        Value::Null => false,
        _ => true,
    })
}

fn dispatch(
    daemon: &Arc<Daemon>,
    method: &str,
    path: &str,
    query: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
) -> Response {
    // Static assets (no auth).
    if method == "GET" {
        match path {
            "/" | "/index.html" => {
                return Response::static_asset("text/html; charset=utf-8", &branded_asset(INDEX_HTML))
            }
            "/app.js" => {
                return Response::static_asset("text/javascript; charset=utf-8", &branded_asset(APP_JS))
            }
            "/style.css" => return Response::static_asset("text/css; charset=utf-8", STYLE_CSS),
            "/icon.svg" => return Response::static_asset("image/svg+xml", ICON_SVG),
            _ => {}
        }
    }
    if !path.starts_with("/api/") {
        return Response::error(404, "not found");
    }
    if path == "/api/session" && method == "GET" {
        return Response::ok(json!({"authed": is_authed(daemon, headers), "version": crate::daemon::VERSION}));
    }
    if !is_authed(daemon, headers) {
        return Response::error(401, "unauthorized");
    }
    let payload = match parse_body(body) {
        Ok(map) => map,
        Err(err) => return Response::error(400, &err),
    };
    match route(daemon, method, path, query, &payload) {
        Ok(value) => Response::ok(value),
        Err((status, message)) => Response::error(status, &message),
    }
}

type ApiResult = Result<Value, (u16, String)>;

fn bad(msg: impl Into<String>) -> (u16, String) {
    (400, msg.into())
}

fn rule_api_error(err: String) -> (u16, String) {
    if let Some(rest) = err.strip_prefix("not found:") {
        (404, rest.trim().to_string())
    } else {
        (400, err)
    }
}

fn route(
    daemon: &Arc<Daemon>,
    method: &str,
    path: &str,
    query: &str,
    payload: &Map<String, Value>,
) -> ApiResult {
    let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    match (method, segments.as_slice()) {
        ("GET", ["api", "status"]) => Ok(daemon.status()),
        ("GET", ["api", "stats"]) => Ok(daemon.activity.dns_stats()),
        ("GET", ["api", "stats", "countries"]) => Ok(daemon.geo.stats()),
        ("POST", ["api", "geo", "refresh"]) => {
            let force = bool_field(payload, "force").unwrap_or(false);
            let started = daemon.geo.refresh(force);
            let mut value = daemon.geo.stats();
            if let Some(obj) = value.as_object_mut() {
                obj.insert("ok".into(), json!(true));
                obj.insert("started".into(), json!(started));
            }
            Ok(value)
        }
        ("POST", ["api", "protected"]) => {
            let Some(on) = payload.get("on") else {
                return Err(bad("expected {on: true|false}"));
            };
            let on = match on {
                Value::Bool(b) => *b,
                Value::Number(n) => n.as_i64().unwrap_or(0) != 0,
                _ => return Err(bad("on must be a boolean")),
            };
            daemon.set_protected(on).map_err(bad)?;
            Ok(json!({"ok": true, "protected": on}))
        }
        ("GET", ["api", "apps"]) => Ok(daemon.apps()),
        ("GET", ["api", "apps", "usage"]) => Ok(daemon.apps_usage()),
        ("POST", ["api", "firewall"]) => {
            daemon.configure_firewall(payload).map_err(bad)?;
            Ok(daemon.apps())
        }
        ("GET", ["api", "firewall", "rules"]) => Ok(daemon.firewall_rules_status()),
        ("POST", ["api", "firewall", "rules"]) => {
            daemon.upsert_firewall_rule(payload, None).map_err(rule_api_error)
        }
        ("PUT", ["api", "firewall", "rules", id])
        | ("POST", ["api", "firewall", "rules", id]) => {
            let id = percent_decode(id);
            daemon
                .upsert_firewall_rule(payload, Some(&id))
                .map_err(rule_api_error)
        }
        ("DELETE", ["api", "firewall", "rules", id]) => {
            let id = percent_decode(id);
            daemon
                .delete_firewall_rule(&id)
                .map_err(rule_api_error)?;
            Ok(daemon.firewall_rules_status())
        }
        ("POST", ["api", "firewall", "rules", id, "toggle"]) => {
            let id = percent_decode(id);
            let Some(enabled) = bool_field(payload, "enabled") else {
                return Err(bad("expected {enabled: true|false}"));
            };
            daemon
                .set_firewall_rule_enabled(&id, enabled)
                .map_err(rule_api_error)?;
            Ok(daemon.firewall_rules_status())
        }
        ("GET", ["api", "service"]) => Ok(daemon.service_status()),
        ("POST", ["api", "service", "autostart"]) => {
            daemon.configure_service_autostart(payload).map_err(bad)
        }
        ("POST", ["api", "apps"]) => {
            let uid = payload
                .get("uid")
                .and_then(|v| match v {
                    Value::Number(n) => n.as_u64().map(|x| x as u32),
                    Value::String(s) => s.trim().parse::<u32>().ok(),
                    _ => None,
                })
                .ok_or_else(|| bad("uid required"))?;
            if payload.contains_key("preset") || payload.contains_key("bypass") {
                daemon.set_app_config(uid, payload).map_err(bad)?;
                return Ok(daemon.apps());
            }
            let action = payload
                .get("action")
                .and_then(|v| v.as_str())
                .ok_or_else(|| bad("action must be allow|block"))?;
            daemon.set_app_rule(uid, action).map_err(bad)?;
            Ok(json!({"ok": true}))
        }
        ("POST", ["api", "apps", "config"]) => {
            let uid = payload
                .get("uid")
                .and_then(|v| match v {
                    Value::Number(n) => n.as_u64().map(|x| x as u32),
                    Value::String(s) => s.trim().parse::<u32>().ok(),
                    _ => None,
                })
                .ok_or_else(|| bad("uid required"))?;
            daemon.set_app_config(uid, payload).map_err(bad)?;
            Ok(daemon.apps())
        }
        ("DELETE", ["api", "apps", uid]) => {
            let uid: u32 = uid.parse().map_err(|_| bad("bad uid"))?;
            daemon.clear_app_rule(uid).map_err(bad)?;
            Ok(json!({"ok": true}))
        }
        ("POST", ["api", "policy"]) => {
            let policy = payload
                .get("policy")
                .and_then(|v| v.as_str())
                .ok_or_else(|| bad("policy must be allow|block"))?;
            daemon.set_policy(policy).map_err(bad)?;
            Ok(json!({"ok": true}))
        }
        ("POST", ["api", "apps", "refresh"]) => Ok(json!({"ok": true})),
        ("GET", ["api", "blocklists"]) => Ok(daemon.blocklists.stats()),
        ("POST", ["api", "blocklists"]) => {
            let id = payload.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let Some(enabled) = bool_field(payload, "enabled") else {
                return Err(bad("expected {id, enabled}"));
            };
            daemon.set_blocklist(id, enabled).map_err(bad)?;
            Ok(json!({"ok": true}))
        }
        ("POST", ["api", "blocklists", "custom"]) => {
            let url = payload.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let enabled = bool_field(payload, "enabled").unwrap_or(true);
            let cid = daemon.add_custom_list(url, enabled).map_err(bad)?;
            Ok(json!({"ok": true, "id": cid}))
        }
        ("DELETE", ["api", "blocklists", "custom", cid]) => {
            daemon.remove_custom_list(&percent_decode(cid)).map_err(bad)?;
            Ok(json!({"ok": true}))
        }
        ("POST", ["api", "blocklists", "refresh"]) => {
            if query.split('&').any(|p| p == "background=1" || p == "background=true") {
                Ok(daemon.start_blocklist_refresh())
            } else {
                Ok(daemon.refresh_blocklists())
            }
        }
        ("POST", ["api", "blocklists", "test"]) => {
            let domain = payload.get("domain").and_then(|v| v.as_str()).unwrap_or("").trim();
            if domain.is_empty() {
                return Err(bad("domain required"));
            }
            let reason = daemon.matcher(domain);
            Ok(json!({"blocked": reason.is_some(), "reason": reason}))
        }
        ("GET", ["api", "dns"]) => Ok(daemon.dns_status()),
        ("POST", ["api", "dns", "upstream"]) => {
            let kind = payload.get("type").and_then(|v| v.as_str()).unwrap_or("system");
            let url = payload.get("url").and_then(|v| v.as_str()).unwrap_or("");
            daemon.set_upstream(kind, url).map_err(bad)?;
            Ok(json!({"ok": true}))
        }
        ("POST", ["api", "dns", "domain"]) => {
            let domain = payload.get("domain").and_then(|v| v.as_str()).unwrap_or("").trim();
            let action = payload.get("action").and_then(|v| v.as_str()).unwrap_or("");
            if domain.is_empty() || (action != "block" && action != "allow") {
                return Err(bad("expected {domain, action: block|allow}"));
            }
            daemon.add_domain_rule(domain, action).map_err(bad)?;
            Ok(json!({"ok": true}))
        }
        ("DELETE", ["api", "dns", "domain", domain]) => {
            daemon.remove_domain_rule(&percent_decode(domain));
            Ok(json!({"ok": true}))
        }
        ("POST", ["api", "dns", "unblock"]) => {
            let domain = payload
                .get("domain")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if domain.is_empty() {
                return Err(bad("domain required"));
            }
            daemon.add_domain_rule(domain, "allow").map_err(bad)?;
            Ok(json!({"ok": true, "domain": domain, "action": "allow", "message": format!("Unblocked {domain}")}))
        }
        ("POST", ["api", "dns", "rewrite"]) => {
            let domain = payload.get("domain").and_then(|v| v.as_str()).unwrap_or("").trim();
            let target = payload.get("target").and_then(|v| v.as_str()).unwrap_or("").trim();
            if domain.is_empty() || target.is_empty() {
                return Err(bad("expected {domain, target}"));
            }
            let key = daemon.set_rewrite(domain, target).map_err(bad)?;
            Ok(json!({"ok": true, "domain": key, "target": target}))
        }
        ("DELETE", ["api", "dns", "rewrite", domain]) => {
            daemon.remove_rewrite(&percent_decode(domain)).map_err(bad)?;
            Ok(json!({"ok": true}))
        }
        ("POST", ["api", "dns", "hijack"]) => {
            let enabled = bool_field(payload, "enabled").unwrap_or(false);
            daemon.set_hijack(enabled).map_err(bad)?;
            Ok(json!({"ok": true}))
        }
        ("POST", ["api", "dns", "blockmode"]) => {
            let mode = payload.get("mode").and_then(|v| v.as_str()).unwrap_or("");
            daemon.set_block_mode(mode).map_err(bad)?;
            let mode = daemon.cfg.with(|c| c.dns.block_mode.clone());
            Ok(json!({"ok": true, "block_mode": mode}))
        }
        ("POST", ["api", "dns", "clearlog"]) => {
            daemon.activity.clear_log();
            Ok(json!({"ok": true}))
        }
        ("GET", ["api", "proxy"]) => Ok(daemon.proxy_status()),
        ("POST", ["api", "proxy"]) => {
            daemon.configure_proxy(payload).map_err(bad)?;
            Ok(json!({"ok": true}))
        }
        ("POST", ["api", "proxy", "toggle"]) => {
            let enabled = bool_field(payload, "enabled").unwrap_or(false);
            daemon.toggle_proxy(enabled).map_err(bad)?;
            Ok(json!({"ok": true}))
        }
        ("POST", ["api", "proxy", "import"]) => daemon.import_proxies(payload).map_err(bad),
        ("POST", ["api", "proxy", "import-wireguard"])
        | ("POST", ["api", "proxy", "wireguard"]) => daemon.import_wireguard(payload).map_err(bad),
        ("POST", ["api", "proxy", "wireguard", "helper"]) => {
            daemon.install_wireguard_helper().map_err(bad)
        }
        ("POST", ["api", "proxy", "use"]) => {
            let index = payload
                .get("index")
                .and_then(|v| match v {
                    Value::Number(n) => n.as_u64(),
                    Value::String(s) => s.trim().parse::<u64>().ok(),
                    _ => None,
                })
                .ok_or_else(|| bad("index required"))?;
            daemon.use_proxy_profile(index as usize).map_err(bad)
        }
        ("DELETE", ["api", "proxy", "profile", index]) => {
            let index: u64 = index.parse().map_err(|_| bad("bad profile index"))?;
            daemon.remove_proxy_profile(index as usize).map_err(bad)
        }
        ("POST", ["api", "proxy", "test"]) => daemon.test_proxy(payload).map_err(bad),
        ("POST", ["api", "proxy", "profiles", "refresh"])
        | ("POST", ["api", "proxy", "profiles", "probe"]) => Ok(daemon.refresh_profile_ips()),
        ("POST", ["api", "proxy", "profiles", "dedupe"]) => daemon.dedupe_warp_profiles(payload).map_err(bad),
        ("GET", ["api", "proxy", "public-ip"]) => Ok(daemon.check_public_ip(payload)),
        ("POST", ["api", "proxy", "public-ip"]) => Ok(daemon.check_public_ip(payload)),
        ("POST", ["api", "proxy", "rotate"]) => Ok(daemon.rotate_proxy_now()),
        ("POST", ["api", "proxy", "rotation"]) => daemon.configure_rotation(payload).map_err(bad),
        ("POST", ["api", "proxy", "rotation", "release"]) => {
            daemon.release_rotation_cooldown(payload).map_err(bad)
        }
        ("POST", ["api", "mode"]) => {
            let mode = payload.get("mode").and_then(|v| v.as_str()).unwrap_or("");
            daemon.set_mode(mode).map_err(bad)?;
            Ok(json!({"ok": true, "mode": daemon.mode()}))
        }
        ("GET", ["api", "config"]) => Ok(daemon.export_config()),
        ("POST", ["api", "config"]) => {
            let value = Value::Object(payload.clone());
            daemon.import_config(&value).map_err(bad)
        }
        ("GET", ["api", "settings"]) => Ok(daemon.settings()),
        ("POST", ["api", "settings"]) => {
            daemon.set_settings(payload).map_err(bad)?;
            Ok(json!({"ok": true}))
        }
        ("GET", ["api", "activity"]) => {
            let q = parse_query(query);
            let limit = q
                .get("limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(200);
            Ok(json!({
                "events": daemon.activity.events(limit),
                "blocked_events": daemon.activity.blocked_events(limit)
            }))
        }
        ("GET", ["api", "bypass"]) => Ok(daemon.bypass_status()),
        ("POST", ["api", "bypass"]) => daemon.bypass_update(payload).map_err(bad),
        ("POST", ["api", "bypass", "probe"]) => {
            let full = bool_field(payload, "full").unwrap_or(false);
            let apply = bool_field(payload, "apply").unwrap_or(false);
            Ok(daemon.bypass_probe(full, apply))
        }
        ("POST", ["api", "bypass", "activate"]) => daemon.bypass_activate().map_err(bad),
        ("POST", ["api", "bypass", "disable"]) => daemon.bypass_disable().map_err(bad),
        _ => Err((404, "not found".into())),
    }
}
