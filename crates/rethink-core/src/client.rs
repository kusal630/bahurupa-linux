//! Shared API client used by `rethinkctl` and `rethink-app`.

use crate::http_client;
use crate::util;
use serde_json::Value;
use std::path::PathBuf;
use std::time::Duration;

pub fn config_path() -> PathBuf {
    if let Ok(path) = std::env::var("RETHINK_CONFIG") {
        if !path.trim().is_empty() {
            return PathBuf::from(path);
        }
    }
    for candidate in ["/etc/rethinkd/config.json", "/var/lib/rethinkd/config.json"] {
        if PathBuf::from(candidate).exists() {
            return PathBuf::from(candidate);
        }
    }
    util::default_config_path()
}

pub fn read_token() -> Result<String, String> {
    if let Ok(token) = std::env::var("RETHINK_TOKEN") {
        if !token.trim().is_empty() {
            return Ok(token.trim().to_string());
        }
    }
    let mut candidates = Vec::new();
    let cfg = config_path();
    if let Some(dir) = cfg.parent() {
        candidates.push(dir.join("token"));
    }
    candidates.push(PathBuf::from("/etc/rethinkd/token"));
    candidates.push(PathBuf::from("/var/lib/rethinkd/token"));
    if let Ok(appdata) = std::env::var("APPDATA") {
        if !appdata.trim().is_empty() {
            candidates.push(PathBuf::from(appdata).join("rethinkd").join("token"));
        }
    }
    if let Some(home) = util::home_dir() {
        candidates.push(home.join(".config").join("rethinkd").join("token"));
    }
    // The config directory's sibling token (already pushed above) is the
    // authoritative location; fall back to the platform default as well.
    if let Some(dir) = util::default_config_path().parent() {
        candidates.push(dir.join("token"));
    }
    for path in candidates {
        if let Ok(text) = std::fs::read_to_string(&path) {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
    }
    Err("could not find API token (set RETHINK_CONFIG or RETHINK_TOKEN)".into())
}

pub fn listen_addr() -> String {
    if let Ok(addr) = std::env::var("RETHINK_ADDR") {
        if !addr.trim().is_empty() {
            return addr.trim().to_string();
        }
    }
    let cfg = config_path();
    if let Ok(text) = std::fs::read_to_string(&cfg) {
        if let Ok(value) = serde_json::from_str::<Value>(&text) {
            if let Some(listen) = value
                .get("settings")
                .and_then(|s| s.get("listen"))
                .and_then(|v| v.as_str())
            {
                if !listen.trim().is_empty() {
                    return listen.trim().to_string();
                }
            }
        }
    }
    "127.0.0.1:8777".into()
}

pub fn base_url() -> String {
    format!("http://{}", listen_addr())
}

pub fn ui_url() -> String {
    let token = read_token().unwrap_or_default();
    let base = base_url();
    if token.is_empty() {
        format!("{base}/")
    } else {
        format!("{base}/?token={token}")
    }
}

pub fn call(method: &str, path: &str, body: Option<&Value>) -> Result<Value, String> {
    call_timeout(method, path, body, Duration::from_secs(15))
}

pub fn call_timeout(
    method: &str,
    path: &str,
    body: Option<&Value>,
    timeout: Duration,
) -> Result<Value, String> {
    let token = read_token()?;
    let url = format!("{}{}", base_url(), path);
    let headers = [
        ("X-Auth-Token", token.as_str()),
        ("Content-Type", "application/json"),
        ("Accept", "application/json"),
    ];
    let payload = body.map(|b| serde_json::to_vec(b).unwrap_or_default());
    let resp = http_client::request(method, &url, &headers, payload.as_deref(), timeout, 16 * 1024 * 1024)?;
    let text = String::from_utf8_lossy(&resp.body);
    let value: Value = serde_json::from_str(&text).unwrap_or_else(|_| {
        serde_json::json!({"error": format!("HTTP {} (not JSON)", resp.status)})
    });
    if resp.status == 401 {
        return Err("unauthorized — API token rejected".into());
    }
    if !(200..300).contains(&resp.status) {
        let msg = value
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("request failed")
            .to_string();
        return Err(format!("{msg} (HTTP {})", resp.status));
    }
    Ok(value)
}
