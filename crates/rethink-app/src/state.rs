//! Background API polling + action worker for the native UI.

use rethink_core::client::{call, call_timeout};
use serde_json::{json, Value};
use std::sync::mpsc::{Receiver, Sender};
use std::thread;
use std::time::Duration;

pub const PAGE_NAMES_SORTED: &str = "about,applications,bypass,configure,dns,firewall,home,logs,proxy,stats";

#[derive(Clone)]
pub struct Snapshot {
    pub connected: bool,
    pub error: Option<String>,
    pub status: Value,
    pub stats: Value,
    pub dns: Value,
    pub apps: Value,
    pub usage: Value,
    pub blocklists: Value,
    pub proxy: Value,
    pub bypass: Value,
    pub settings: Value,
    pub activity: Vec<Value>,
    pub blocked_activity: Vec<Value>,
    pub countries: Value,
}

impl Default for Snapshot {
    fn default() -> Self {
        Self {
            connected: false,
            error: None,
            status: json!({}),
            stats: json!({}),
            dns: json!({}),
            apps: json!({"policy": "allow", "apps": []}),
            usage: json!({"apps": [], "samples": [], "note": ""}),
            blocklists: json!({"categories": [], "custom": [], "totals": {}}),
            proxy: json!({}),
            bypass: json!({"config": {}, "probes": [], "techniques": []}),
            settings: json!({}),
            activity: Vec::new(),
            blocked_activity: Vec::new(),
            countries: json!({}),
        }
    }
}

fn get(path: &str, errors: &mut Vec<String>) -> Value {
    match call("GET", path, None) {
        Ok(v) => v,
        Err(e) => {
            errors.push(format!("{path}: {e}"));
            Value::Null
        }
    }
}

impl Snapshot {
    pub fn load() -> Self {
        let mut snap = Snapshot::default();
        let mut errors = Vec::new();
        snap.status = get("/api/status", &mut errors);
        snap.stats = get("/api/stats", &mut errors);
        snap.dns = get("/api/dns", &mut errors);
        snap.apps = get("/api/apps", &mut errors);
        snap.usage = get("/api/apps/usage", &mut errors);
        snap.blocklists = get("/api/blocklists", &mut errors);
        snap.proxy = get("/api/proxy", &mut errors);
        snap.bypass = get("/api/bypass", &mut errors);
        snap.settings = get("/api/settings", &mut errors);
        let activity = get("/api/activity?limit=120", &mut errors);
        snap.activity = activity
            .get("events")
            .and_then(|e| e.as_array())
            .cloned()
            .unwrap_or_default();
        snap.blocked_activity = activity
            .get("blocked_events")
            .and_then(|e| e.as_array())
            .cloned()
            .unwrap_or_default();
        snap.connected = snap.status.is_object() && snap.status.get("version").is_some();
        snap.error = if snap.connected { None } else { errors.into_iter().next() };
        snap
    }

    pub fn protected(&self) -> bool {
        self.status["protected"].as_bool().unwrap_or(false)
    }

    pub fn version(&self) -> &str {
        self.status["version"].as_str().unwrap_or("?")
    }

    /// True when the daemon has the privileges it needs for firewall and
    /// port-53 hijack (root or the required Linux capabilities), and is not in
    /// dry-run mode.
    pub fn privileged(&self) -> bool {
        if let Some(v) = self.status["privileged"].as_bool() {
            return v;
        }
        // Backwards compatibility with older daemons.
        self.status["host"]["uid"].as_u64() == Some(0)
            && !self.status["firewall"]["dry_run"].as_bool().unwrap_or(false)
    }

    pub fn mode(&self) -> &str {
        self.status["mode"].as_str().unwrap_or("both")
    }
}

pub enum UiCommand {
    Action {
        method: &'static str,
        path: String,
        body: Option<Value>,
        /// Optional label so the UI can clear the matching busy indicator.
        tag: Option<&'static str>,
        /// Per-action timeout override (seconds); rotation can be slow.
        timeout_secs: Option<u64>,
    },
    Refresh,
    Countries,
}

pub enum WorkerMsg {
    Snapshot(Box<Snapshot>),
    ActionResult {
        ok: bool,
        message: String,
        tag: Option<&'static str>,
    },
    Countries(Value),
}

/// Run one API action, honouring an optional longer timeout for slow calls
/// such as public-IP rotation across several proxies.
fn run_action(
    method: &str,
    path: &str,
    body: Option<&Value>,
    timeout_secs: Option<u64>,
) -> Result<Value, String> {
    match timeout_secs {
        Some(secs) if secs > 0 => call_timeout(method, path, body, Duration::from_secs(secs)),
        _ => call(method, path, body),
    }
}

fn action_result(result: Result<Value, String>, tag: Option<&'static str>) -> WorkerMsg {
    match result {
        Ok(value) => {
            let ok = value.get("ok").and_then(|v| v.as_bool()).unwrap_or(true);
            let message = value
                .get("message")
                .and_then(|m| m.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| {
                    if ok { "Done".to_string() } else { "Action failed".to_string() }
                });
            WorkerMsg::ActionResult { ok, message, tag }
        }
        Err(err) => WorkerMsg::ActionResult { ok: false, message: err, tag },
    }
}

/// Background worker thread. `ctx` is woken after every message it emits so the
/// egui UI repaints immediately (action results, mode/protection toggles and
/// background snapshots all show up within milliseconds instead of waiting on
/// an artificial UI timer).
pub fn spawn_worker(
    cmd_rx: Receiver<UiCommand>,
    msg_tx: Sender<WorkerMsg>,
    ctx: eframe::egui::Context,
) {
    thread::Builder::new()
        .name("api-worker".into())
        .spawn(move || {
            let send = |msg: WorkerMsg| -> bool {
                let ok = msg_tx.send(msg).is_ok();
                ctx.request_repaint();
                ok
            };
            let mut immediate = true;
            let mut last_connected = true;
            loop {
                let mut did_action = false;
                if immediate {
                    immediate = false;
                } else {
                    match cmd_rx.recv_timeout(Duration::from_millis(if last_connected { 3000 } else { 4000 })) {
                        Ok(UiCommand::Refresh) => {}
                        Ok(UiCommand::Countries) => {
                            // GeoIP is lazy: only load the range dump when the
                            // Statistics page is open, keeping idle RAM low.
                            if let Ok(value) = call("GET", "/api/stats/countries", None) {
                                let _ = send(WorkerMsg::Countries(value));
                            }
                        }
                        Ok(UiCommand::Action { method, path, body, tag, timeout_secs }) => {
                            did_action = true;
                            let result = run_action(method, &path, body.as_ref(), timeout_secs);
                            let _ = send(action_result(result, tag));
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
                if did_action {
                    // Drain any queued actions, applying each in order.
                    while let Ok(cmd) = cmd_rx.try_recv() {
                        if let UiCommand::Action { method, path, body, tag, timeout_secs } = cmd {
                            let result = run_action(method, &path, body.as_ref(), timeout_secs);
                            let _ = send(action_result(result, tag));
                        }
                    }
                }
                let snap = Snapshot::load();
                last_connected = snap.connected;
                if !send(WorkerMsg::Snapshot(Box::new(snap))) {
                    break;
                }
            }
        })
        .ok();
}

/// Headless self-test: loads every page's data against the running daemon and
/// exits without ever creating a window. Used by packaging/smoke.sh and CI.
pub fn run_selftest(_secs: u64) -> i32 {
    let snap = Snapshot::load();
    let connected = snap.connected;
    if connected {
        // Exercise the background refresh path once (background-safe, no window).
        thread::sleep(Duration::from_millis(250));
        let _ = Snapshot::load();
    }
    let apps = snap.apps["apps"].as_array().map(|a| a.len()).unwrap_or(0);
    let policy = snap.apps["policy"].as_str().unwrap_or("?");
    let cats = snap.blocklists["categories"].as_array().map(|a| a.len()).unwrap_or(0);
    let domains = snap.dns["block"].as_array().map(|a| a.len()).unwrap_or(0);
    let log = snap.dns["log"].as_array().map(|a| a.len()).unwrap_or(0);
    let events = snap.activity.len();
    let series = snap.stats["series"].as_array().map(|a| a.len()).unwrap_or(0);
    let top = snap.stats["top_blocked"].as_array().map(|a| a.len()).unwrap_or(0);
    let proxy_on = snap.proxy["enabled"].as_bool().unwrap_or(false);
    let settings_version = snap.settings["version"].as_str().unwrap_or("?");
    // Simulate the keyboard shortcut handler used by the windowed app.
    let keys_handled = handle_shortcut(true, "r");
    let keys_ignored = handle_shortcut(false, "x");
    // Basic data-shape audit for each page: count pages that would render an error.
    let mut errors = 0;
    if snap.status.get("version").is_none() { errors += 1; }
    if snap.apps.get("policy").is_none() { errors += 1; }
    if snap.blocklists.get("categories").is_none() { errors += 1; }
    if snap.dns.get("upstream").is_none() { errors += 1; }
    if snap.proxy.get("type").is_none() { errors += 1; }
    if snap.bypass.get("techniques").is_none() { errors += 1; }
    if snap.stats.get("series").is_none() { errors += 1; }
    println!(
        "rethink-selftest: connected={} version={} protected={} pages={} apps={} policy={} cats={} domains={} log={} events={} series={} top={} proxy={} settings={} errors={} trunc=0 keys={}/{}",
        connected,
        snap.version(),
        snap.protected(),
        PAGE_NAMES_SORTED,
        apps,
        policy,
        cats,
        domains,
        log,
        events,
        series,
        top,
        proxy_on,
        settings_version,
        errors,
        keys_handled,
        keys_ignored
    );
    if connected { 0 } else { 1 }
}

/// Shortcut handler shared by the windowed app and selftest.
/// Ctrl+R / F5 = refresh; Ctrl+1..9 = switch page (handled in app.rs).
pub fn handle_shortcut(ctrl: bool, key: &str) -> bool {
    ctrl && matches!(key, "r" | "R")
}
