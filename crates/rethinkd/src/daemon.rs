//! Daemon wiring: config -> DNS, firewall, proxy, activity, HTTP API.

use rethink_core::activity::Activity;
use rethink_core::blocklists::{normalise, BlocklistManager, CATEGORIES};
use rethink_core::bypass::{ProbeResult, BypassManager};
use rethink_core::config::{random_token, ConfigStore, BLOCK_MODES, MODES};
use rethink_core::dns::server::{DnsHooks, DnsServer};
use rethink_core::dns::upstream::{system_nameservers, Upstream};
use rethink_core::dns::wire::qtype_name;
use rethink_core::firewall::{discover_apps, Firewall};
use rethink_core::geo::Geo;
use rethink_core::proxy::{parse_proxies, profiles_contain, verify_tunnel, TransparentProxy};
use rethink_core::util::{euid, has_admin_privileges, has_capability, has_kernel_firewall, kernel_release, now_secs, os_name};
use serde_json::{json, Map, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub struct Daemon {
    pub cfg: Arc<ConfigStore>,
    pub activity: Arc<Activity>,
    pub geo: Arc<Geo>,
    pub blocklists: Arc<BlocklistManager>,
    pub upstream: Arc<Upstream>,
    pub firewall: Arc<Firewall>,
    pub proxy: Arc<TransparentProxy>,
    pub bypass: Arc<BypassManager>,
    pub dns: Mutex<Option<DnsServer>>,
    pub last_proxy_test: Mutex<Option<Value>>,
    pub started: i64,
    pub dry_run: bool,
    pub verbose: bool,
    stop: AtomicBool,
}

impl Daemon {
    pub fn new(config_path: PathBuf, dry_run: bool, verbose: bool) -> Arc<Self> {
        let cfg = Arc::new(ConfigStore::new(config_path.clone(), None));
        let data_dir: PathBuf = if config_path.starts_with("/etc/") {
            PathBuf::from("/var/lib/rethinkd")
        } else {
            config_path
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| PathBuf::from("."))
        };
        let cache_dir = data_dir.join("cache");
        let log_size = cfg.with(|c| c.dns.log_size);
        let activity = Arc::new(Activity::new(log_size));
        let geo = Arc::new(Geo::new());
        let blocklists = Arc::new(BlocklistManager::new(cache_dir));
        let upstream = Arc::new(Upstream::new());
        let firewall = Arc::new(Firewall::new(cfg.clone(), dry_run));
        let proxy = Arc::new(TransparentProxy::new(cfg.clone(), activity.clone()));
        let bypass = Arc::new(BypassManager::new());

        let daemon = Arc::new(Self {
            cfg,
            activity,
            geo,
            blocklists,
            upstream,
            firewall,
            proxy,
            bypass,
            dns: Mutex::new(None),
            last_proxy_test: Mutex::new(None),
            started: now_secs(),
            dry_run,
            verbose,
            stop: AtomicBool::new(false),
        });
        daemon.configure_upstream_from_cfg();
        daemon.reconfigure_blocklists();
        daemon
    }

    pub fn token(&self) -> String {
        self.cfg.token()
    }

    pub fn start(&self) -> Result<(), String> {
        self.cfg.token();
        self.blocklists.load_cache();
        self.reconfigure_blocklists();
        self.configure_upstream_from_cfg();
        if self.cfg.snapshot().dns.enabled {
            self.start_dns();
        }
        if let Err(err) = self.firewall.apply() {
            eprintln!("firewall: not applied ({err})");
        }
        let conf = self.cfg.snapshot();
        if conf.proxy.enabled {
            let port = conf.proxy.listen_port();
            if port != 0 {
                if let Err(err) = self.proxy.start(port) {
                    eprintln!("proxy: {err}");
                }
            }
        }
        Ok(())
    }

    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
        self.stop_dns();
        self.proxy.stop();
    }

    fn configure_upstream_from_cfg(&self) {
        let (kind, url) = self.cfg.with(|c| (c.dns.upstream.kind.clone(), c.dns.upstream.url.clone()));
        if self.upstream.configure(&kind, &url).is_err() {
            let _ = self.upstream.configure("system", "");
        }
    }

    fn reconfigure_blocklists(&self) {
        let conf = self.cfg.snapshot();
        self.blocklists.configure(
            &conf.blocklists.categories,
            &conf.blocklists.custom,
            &conf.domains.block,
            &conf.domains.allow,
        );
    }

    pub fn matcher(&self, name: &str) -> Option<String> {
        let protected = self.cfg.with(|c| c.protected);
        if !protected {
            return None;
        }
        let domain = normalise(name)?;
        self.blocklists.check(&domain)
    }

    fn can_bind(endpoint: &str) -> bool {
        let port = endpoint
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse::<u16>().ok())
            .unwrap_or(0);
        if port >= 1024 {
            return true;
        }
        euid() == 0 || has_capability(10)
    }

    pub fn start_dns(&self) {
        self.stop_dns();
        let conf = self.cfg.snapshot();
        if conf.dns.listen.is_empty() {
            eprintln!("dns: no listen addresses configured — DNS filtering is off");
            return;
        }
        let mut endpoints = Vec::new();
        for endpoint in &conf.dns.listen {
            if !Self::can_bind(endpoint) {
                eprintln!("dns: skipping {endpoint} (needs CAP_NET_BIND_SERVICE)");
                continue;
            }
            endpoints.push(endpoint.clone());
        }
        if endpoints.is_empty() {
            eprintln!("dns: no usable listen address — DNS filtering is off");
            return;
        }
        let cfg = self.cfg.clone();
        let blocklists = self.blocklists.clone();
        let activity = self.activity.clone();
        let geo = self.geo.clone();
        let matcher: rethink_core::dns::server::Matcher = Arc::new(move |name: &str| {
            if !cfg.with(|c| c.protected) {
                return None;
            }
            let domain = normalise(name)?;
            blocklists.check(&domain)
        });
        let on_query_act = activity.clone();
        let on_query: rethink_core::dns::server::QueryHook =
            Arc::new(move |name: &str, qtype: u16, client: &str, blocked: bool, reason: Option<&str>| {
                on_query_act.dns_query(name, &qtype_name(qtype), client, blocked, reason);
            });
        let on_answers_geo = geo.clone();
        let on_answers: rethink_core::dns::server::AnswersHook =
            Arc::new(move |_name: &str, ips: Vec<String>| {
                on_answers_geo.record(&ips);
            });
        let server = DnsServer::new(
            endpoints.clone(),
            self.upstream.clone(),
            DnsHooks {
                matcher,
                on_query,
                on_answers: Some(on_answers),
            },
            &conf.dns.block_mode,
        );
        match server.start() {
            Ok(()) => {
                *self.dns.lock().unwrap() = Some(server);
            }
            Err(err) => {
                eprintln!("dns: cannot bind {endpoints:?}: {err}");
            }
        }
    }

    pub fn stop_dns(&self) {
        let server = self.dns.lock().unwrap().take();
        if let Some(server) = server {
            server.stop();
        }
    }

    pub fn mode(&self) -> String {
        let (dns_on, fw_on) = self.cfg.with(|c| (c.dns.enabled, c.firewall.enabled));
        match (dns_on, fw_on) {
            (true, true) => "both".into(),
            (true, false) => "dns".into(),
            (false, true) => "firewall".into(),
            (false, false) => "off".into(),
        }
    }

    pub fn set_mode(&self, mode: &str) -> Result<(), String> {
        let mode = mode.trim().to_ascii_lowercase();
        if !MODES.contains(&mode.as_str()) {
            return Err(format!("mode must be one of {}", MODES.join(", ")));
        }
        let dns_on = mode == "both" || mode == "dns";
        let fw_on = mode == "both" || mode == "firewall";
        self.cfg.update(|c| {
            c.dns.enabled = dns_on;
            c.firewall.enabled = fw_on;
        })?;
        if dns_on {
            let running = self.dns.lock().unwrap().is_some();
            if !running {
                self.start_dns();
            }
        } else {
            self.stop_dns();
        }
        let _ = self.firewall.apply();
        Ok(())
    }

    pub fn set_protected(&self, on: bool) -> Result<(), String> {
        self.cfg.update(|c| c.protected = on)?;
        let _ = self.firewall.apply();
        Ok(())
    }

    pub fn set_block_mode(&self, mode: &str) -> Result<(), String> {
        let mode = mode.trim().to_ascii_lowercase();
        if !BLOCK_MODES.contains(&mode.as_str()) {
            return Err(format!("block mode must be one of {}", BLOCK_MODES.join(", ")));
        }
        self.cfg.update(|c| c.dns.block_mode = mode.clone())?;
        if let Some(server) = self.dns.lock().unwrap().as_ref() {
            server.set_block_mode(&mode);
        }
        Ok(())
    }

    pub fn set_upstream(&self, kind: &str, url: &str) -> Result<(), String> {
        self.upstream.configure(kind, url)?;
        let kind = kind.trim().to_ascii_lowercase();
        let url = url.trim().to_string();
        self.cfg.update(|c| {
            c.dns.upstream.kind = kind;
            c.dns.upstream.url = url;
        })
    }

    pub fn add_domain_rule(&self, domain: &str, action: &str) -> Result<(), String> {
        if action != "block" && action != "allow" {
            return Err("action must be block|allow".into());
        }
        let domain = normalise(domain).ok_or_else(|| "invalid domain".to_string())?;
        self.cfg.update(|c| {
            c.domains.block.retain(|d| d != &domain);
            c.domains.allow.retain(|d| d != &domain);
            if action == "block" {
                c.domains.block.push(domain.clone());
            } else {
                c.domains.allow.push(domain.clone());
            }
        })?;
        self.reconfigure_blocklists();
        Ok(())
    }

    pub fn remove_domain_rule(&self, domain: &str) {
        let domain = normalise(domain).unwrap_or_else(|| domain.trim().to_ascii_lowercase());
        let _ = self.cfg.update(|c| {
            c.domains.block.retain(|d| d != &domain);
            c.domains.allow.retain(|d| d != &domain);
        });
        self.reconfigure_blocklists();
    }

    pub fn set_hijack(&self, enabled: bool) -> Result<(), String> {
        self.cfg.update(|c| c.dns.hijack = enabled)?;
        let _ = self.firewall.apply();
        Ok(())
    }

    // -- apps ------------------------------------------------------------
    pub fn apps(&self) -> Value {
        let conf = self.cfg.snapshot();
        let policy = conf.firewall.policy.clone();
        let explicit = conf.firewall.apps;
        let mut apps = discover_apps(&policy, &explicit);
        let counters = self.firewall.counters();
        for app in apps.iter_mut() {
            if let Some(obj) = app.as_object_mut() {
                let uid = obj.get("uid").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                let action = obj.get("action").and_then(|v| v.as_str()).unwrap_or("allow").to_string();
                let (packets, bytes) = counters.get(&uid).copied().unwrap_or((0, 0));
                obj.insert("packets".into(), json!(packets));
                obj.insert("dropped".into(), json!(if action == "block" { packets } else { 0 }));
                obj.insert("bytes".into(), json!(bytes));
            }
        }
        json!({"policy": policy, "apps": apps})
    }

    pub fn set_app_rule(&self, uid: u32, action: &str) -> Result<(), String> {
        if action != "allow" && action != "block" {
            return Err("action must be allow|block".into());
        }
        self.cfg.update(|c| {
            c.firewall.apps.insert(uid.to_string(), action.to_string());
        })?;
        let _ = self.firewall.apply();
        Ok(())
    }

    pub fn clear_app_rule(&self, uid: u32) -> Result<(), String> {
        self.cfg.update(|c| {
            c.firewall.apps.remove(&uid.to_string());
        })?;
        let _ = self.firewall.apply();
        Ok(())
    }

    pub fn set_policy(&self, policy: &str) -> Result<(), String> {
        if policy != "allow" && policy != "block" {
            return Err("policy must be allow|block".into());
        }
        self.cfg.update(|c| c.firewall.policy = policy.to_string())?;
        let _ = self.firewall.apply();
        Ok(())
    }

    // -- blocklists ------------------------------------------------------
    pub fn set_blocklist(&self, item_id: &str, enabled: bool) -> Result<(), String> {
        if item_id.is_empty() {
            return Err("expected {id, enabled}".into());
        }
        if CATEGORIES.iter().any(|c| c.id == item_id) {
            self.cfg.update(|c| {
                c.blocklists.categories.insert(item_id.to_string(), enabled);
            })?;
        } else {
            self.cfg.update(|c| {
                if let Some(entry) = c.blocklists.custom.iter_mut().find(|e| e.id == item_id) {
                    entry.enabled = enabled;
                }
            })?;
        }
        self.blocklists.set_enabled(item_id, enabled);
        self.reconfigure_blocklists();
        Ok(())
    }

    pub fn add_custom_list(&self, url: &str, enabled: bool) -> Result<String, String> {
        let url = url.trim();
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return Err("url must be http(s)".into());
        }
        let cid = random_token(4);
        self.cfg.update(|c| {
            c.blocklists.custom.push(rethink_core::config::CustomList {
                id: cid.clone(),
                url: url.to_string(),
                enabled,
            });
        })?;
        self.reconfigure_blocklists();
        self.blocklists.set_enabled(&cid, enabled);
        // Best-effort synchronous initial fetch so the list is usable now.
        let _ = self.blocklists.refresh_custom(&cid, url);
        self.reconfigure_blocklists();
        Ok(cid)
    }

    pub fn remove_custom_list(&self, cid: &str) -> Result<(), String> {
        self.cfg.update(|c| {
            c.blocklists.custom.retain(|e| e.id != cid);
        })?;
        self.blocklists.remove_custom(cid);
        self.reconfigure_blocklists();
        Ok(())
    }

    pub fn refresh_blocklists(&self) -> Value {
        let conf = self.cfg.snapshot();
        let mut total_domains = 0usize;
        let mut total_categories = 0usize;
        for cat in CATEGORIES {
            if conf.blocklists.categories.get(cat.id).copied().unwrap_or(cat.default) {
                if let Ok(result) = self.blocklists.refresh_category(cat.id) {
                    total_domains += result.get("count").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                    total_categories += 1;
                }
            }
        }
        for entry in &conf.blocklists.custom {
            let result = self.blocklists.refresh_custom(&entry.id, &entry.url);
            total_domains += result.get("count").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        }
        self.reconfigure_blocklists();
        json!({"ok": true, "categories": total_categories, "domains": total_domains})
    }

    pub fn dns_status(&self) -> Value {
        let stats = self.activity.dns_stats();
        let conf = self.cfg.snapshot();
        let endpoints: Vec<String> = self
            .dns
            .lock()
            .unwrap()
            .as_ref()
            .map(|s| s.endpoints())
            .unwrap_or_default();
        let listen = endpoints
            .first()
            .cloned()
            .unwrap_or_else(|| conf.dns.listen.first().cloned().unwrap_or_default());
        json!({
            "enabled": conf.dns.enabled,
            "block_mode": conf.dns.block_mode,
            "upstream": {"type": conf.dns.upstream.kind, "url": conf.dns.upstream.url},
            "hijack": conf.dns.hijack,
            "listen": listen,
            "listening": endpoints,
            "queries": stats.get("queries").cloned().unwrap_or(json!(0)),
            "blocked": stats.get("blocked").cloned().unwrap_or(json!(0)),
            "log": self.activity.log(conf.dns.log_size),
            "allow": conf.domains.allow,
            "block": conf.domains.block
        })
    }

    // -- proxy -----------------------------------------------------------
    pub fn proxy_status(&self) -> Value {
        let conf = self.cfg.snapshot();
        let proxy = conf.proxy;
        let stats = self.proxy.status();
        let endpoint = if proxy.enabled && !proxy.host.is_empty() && proxy.port != 0 {
            Some(format!("{}://{}:{}", proxy.kind, proxy.host, proxy.port))
        } else {
            None
        };
        let profiles: Vec<Value> = proxy
            .profiles
            .iter()
            .enumerate()
            .map(|(index, p)| {
                let current = proxy.kind == p.kind
                    && proxy.host.eq_ignore_ascii_case(&p.host)
                    && proxy.port == p.port
                    && proxy.username == p.username;
                json!({
                    "index": index,
                    "name": p.name,
                    "type": p.kind,
                    "host": p.host,
                    "port": p.port,
                    "username": p.username,
                    "password_set": !p.password.is_empty(),
                    "active": current && proxy.enabled,
                    "selected": current,
                })
            })
            .collect();
        json!({
            "enabled": proxy.enabled,
            "type": proxy.kind,
            "host": proxy.host,
            "port": proxy.port,
            "local_port": proxy.local_port,
            "username": proxy.username,
            "password_set": !proxy.password.is_empty(),
            "bypass_lan": proxy.bypass_lan,
            "bypass_domains": proxy.bypass_domains,
            "active": stats.get("active").cloned().unwrap_or(json!(0)),
            "relayed": stats.get("relayed").cloned().unwrap_or(json!(0)),
            "bypassed": stats.get("bypassed").cloned().unwrap_or(json!(0)),
            "last_error": stats.get("last_error").cloned().unwrap_or(Value::Null),
            "endpoint": endpoint,
            "listening_port": stats.get("port").cloned().unwrap_or(json!(0)),
            "profiles": profiles,
            "profile_count": proxy.profiles.len(),
            "last_test": self.last_proxy_test.lock().unwrap().clone()
        })
    }

    /// Import proxy URIs/JSON from pasted text or a fetched URL into the saved
    /// profile list. Optionally activates the first imported proxy.
    pub fn import_proxies(&self, payload: &Map<String, Value>) -> Result<Value, String> {
        let text = if let Some(text) = payload.get("text").and_then(|v| v.as_str()) {
            text.to_string()
        } else if let Some(url) = payload.get("url").and_then(|v| v.as_str()) {
            let url = url.trim();
            if !(url.starts_with("http://") || url.starts_with("https://")) {
                return Err("url must start with http:// or https://".into());
            }
            let body = rethink_core::http_client::fetch(
                url,
                "rethinkd/proxy-import",
                Duration::from_secs(12),
                512 * 1024,
            )
            .map_err(|e| format!("fetch proxy list: {e}"))?;
            String::from_utf8_lossy(&body).into_owned()
        } else {
            return Err("expected {text} or {url}".into());
        };
        let parsed = parse_proxies(&text);
        if parsed.is_empty() {
            return Err(
                "no valid proxies found (supported: http, https, socks5, socks5s; host:port)".into(),
            );
        }
        let replace = payload.get("replace").and_then(|v| v.as_bool()).unwrap_or(false);
        let activate = payload.get("activate").and_then(|v| v.as_bool()).unwrap_or(false);
        let imported = parsed.len();
        let first = parsed.first().cloned();
        let mut saved_total = 0usize;
        let mut added = 0usize;
        self.cfg.update(|c| {
            if replace {
                c.proxy.profiles.clear();
            }
            for p in &parsed {
                if !profiles_contain(&c.proxy.profiles, p) {
                    c.proxy.profiles.push(p.clone());
                    added += 1;
                }
            }
            if c.proxy.profiles.len() > 1000 {
                c.proxy.profiles.truncate(1000);
            }
            saved_total = c.proxy.profiles.len();
            if activate {
                if let Some(profile) = &first {
                    c.proxy.kind = profile.kind.clone();
                    c.proxy.host = profile.host.clone();
                    c.proxy.port = profile.port;
                    c.proxy.username = profile.username.clone();
                    c.proxy.password = profile.password.clone();
                    c.proxy.enabled = true;
                }
            }
        })?;
        if activate {
            self.apply_proxy();
        }
        let mut status = self.proxy_status();
        if let Some(obj) = status.as_object_mut() {
            obj.insert("ok".into(), json!(true));
            obj.insert("imported".into(), json!(imported));
            obj.insert("added".into(), json!(added));
            obj.insert("total".into(), json!(saved_total));
            obj.insert("replaced".into(), json!(replace));
            obj.insert("activated".into(), json!(activate && first.is_some()));
            obj.insert(
                "message".into(),
                json!(format!("Imported {added} prox{} ({saved_total} saved)", if added == 1 { "y" } else { "ies" })),
            );
        }
        Ok(status)
    }

    pub fn use_proxy_profile(&self, index: usize) -> Result<Value, String> {
        let conf = self.cfg.snapshot();
        let profile = conf
            .proxy
            .profiles
            .get(index)
            .cloned()
            .ok_or_else(|| "profile index out of range".to_string())?;
        self.cfg.update(|c| {
            c.proxy.kind = profile.kind.clone();
            c.proxy.host = profile.host.clone();
            c.proxy.port = profile.port;
            c.proxy.username = profile.username.clone();
            c.proxy.password = profile.password.clone();
            c.proxy.enabled = true;
        })?;
        self.apply_proxy();
        let mut status = self.proxy_status();
        if let Some(obj) = status.as_object_mut() {
            obj.insert("ok".into(), json!(true));
            obj.insert(
                "message".into(),
                json!(format!(
                    "Using {}://{}:{}",
                    profile.kind, profile.host, profile.port
                )),
            );
        }
        Ok(status)
    }

    pub fn remove_proxy_profile(&self, index: usize) -> Result<Value, String> {
        let mut removed = false;
        self.cfg.update(|c| {
            if index < c.proxy.profiles.len() {
                c.proxy.profiles.remove(index);
                removed = true;
            }
        })?;
        if !removed {
            return Err("profile index out of range".into());
        }
        let mut status = self.proxy_status();
        if let Some(obj) = status.as_object_mut() {
            obj.insert("ok".into(), json!(true));
        }
        Ok(status)
    }

    /// Test the current proxy (or a saved profile) by opening a CONNECT/SOCKS5
    /// tunnel and exchanging a probe with the target.
    pub fn test_proxy(&self, payload: &Map<String, Value>) -> Result<Value, String> {
        let conf = self.cfg.snapshot();
        let (kind, host, port, username, password, source) = if let Some(index) =
            payload.get("index").and_then(|v| v.as_u64())
        {
            let profile = conf
                .proxy
                .profiles
                .get(index as usize)
                .ok_or_else(|| "profile index out of range".to_string())?;
            (
                profile.kind.clone(),
                profile.host.clone(),
                profile.port,
                profile.username.clone(),
                profile.password.clone(),
                format!("profile:{}", profile.name),
            )
        } else {
            (
                conf.proxy.kind.clone(),
                conf.proxy.host.clone(),
                conf.proxy.port,
                conf.proxy.username.clone(),
                conf.proxy.password.clone(),
                "current".to_string(),
            )
        };
        if host.is_empty() || port == 0 {
            return Err("proxy needs host and port".into());
        }
        let (target_host, target_port) = parse_test_target(payload.get("target").and_then(|v| v.as_str()))?;
        let endpoint = format!("{kind}://{host}:{port}");
        let target = format!("{target_host}:{target_port}");
        let timeout = Duration::from_secs(6);
        let started = std::time::Instant::now();
        let result = verify_tunnel(
            &kind,
            &host,
            port,
            &username,
            &password,
            &target_host,
            target_port,
            timeout,
        );
        let elapsed_ms = started.elapsed().as_millis() as u64;
        let value = match result {
            Ok((_ms, detail)) => json!({
                "ok": true,
                "endpoint": endpoint,
                "target": target,
                "source": source,
                "elapsed_ms": elapsed_ms,
                "detail": detail,
                "error": Value::Null,
                "at": now_secs(),
            }),
            Err(err) => json!({
                "ok": false,
                "endpoint": endpoint,
                "target": target,
                "source": source,
                "elapsed_ms": elapsed_ms,
                "detail": Value::Null,
                "error": err,
                "at": now_secs(),
            }),
        };
        *self.last_proxy_test.lock().unwrap() = Some(value.clone());
        let mut out = value;
        let test_ok = out.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        let message = if test_ok {
            format!("Proxy tunnel OK ({elapsed_ms} ms)")
        } else {
            let err = out
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("failed")
                .to_string();
            format!("Proxy tunnel failed: {err}")
        };
        if let Some(obj) = out.as_object_mut() {
            obj.insert("message".into(), json!(message));
        }
        Ok(out)
    }

    pub fn configure_proxy(&self, payload: &Map<String, Value>) -> Result<(), String> {
        // Profile list is managed by /api/proxy/import; ignore it here.
        let mut conf = self.cfg.snapshot();
        let proxy = &mut conf.proxy;
        if let Some(v) = payload.get("type") {
            proxy.kind = v.as_str().unwrap_or("http").to_string();
        }
        if !matches!(proxy.kind.as_str(), "http" | "socks5" | "https" | "socks5s") {
            return Err("type must be http|socks5|https|socks5s".into());
        }
        if let Some(v) = payload.get("host") {
            proxy.host = v.as_str().unwrap_or("").trim().to_string();
        }
        if let Some(v) = payload.get("port") {
            proxy.port = value_to_u16(v).ok_or_else(|| "port must be 0-65535".to_string())?;
        }
        if let Some(v) = payload.get("local_port") {
            proxy.local_port = value_to_u16(v).ok_or_else(|| "local_port must be 0-65535".to_string())?;
        }
        if let Some(v) = payload.get("username") {
            proxy.username = v.as_str().unwrap_or("").to_string();
        }
        if let Some(v) = payload.get("bypass_lan") {
            proxy.bypass_lan = v.as_bool().unwrap_or(true);
        }
        if let Some(v) = payload.get("bypass_domains") {
            proxy.bypass_domains = match v {
                Value::Array(items) => items
                    .iter()
                    .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                    .filter(|s| !s.is_empty())
                    .collect(),
                Value::String(s) => s
                    .split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect(),
                _ => Vec::new(),
            };
        }
        if let Some(pw) = payload.get("password").and_then(|v| v.as_str()) {
            if !pw.is_empty() {
                proxy.password = pw.to_string();
            }
        }
        if let Some(v) = payload.get("enabled") {
            proxy.enabled = v.as_bool().unwrap_or(false);
        }
        if proxy.enabled && (proxy.host.is_empty() || proxy.port == 0) {
            return Err("proxy needs host and port".into());
        }
        self.cfg.update(|c| c.proxy = proxy.clone())?;
        self.apply_proxy();
        Ok(())
    }

    pub fn toggle_proxy(&self, enabled: bool) -> Result<(), String> {
        let conf = self.cfg.snapshot();
        if enabled && (conf.proxy.host.is_empty() || conf.proxy.port == 0) {
            return Err("set host and port first".into());
        }
        self.cfg.update(|c| c.proxy.enabled = enabled)?;
        self.apply_proxy();
        Ok(())
    }

    fn apply_proxy(&self) {
        let conf = self.cfg.snapshot();
        let port = conf.proxy.listen_port();
        if conf.proxy.enabled && port != 0 {
            if let Err(err) = self.proxy.start(port) {
                eprintln!("proxy: {err}");
            }
        } else {
            self.proxy.stop();
        }
        let _ = self.firewall.apply();
    }



    // -- config / settings ----------------------------------------------
    pub fn export_config(&self) -> Value {
        self.cfg.export_value()
    }

    pub fn import_config(&self, payload: &Value) -> Result<Value, String> {
        self.cfg.import_value(payload)?;
        self.configure_upstream_from_cfg();
        self.reconfigure_blocklists();
        let conf = self.cfg.snapshot();
        if conf.dns.enabled {
            let running = self.dns.lock().unwrap().is_some();
            if running {
                if let Some(server) = self.dns.lock().unwrap().as_ref() {
                    server.set_block_mode(&conf.dns.block_mode);
                }
            } else {
                self.start_dns();
            }
        } else {
            self.stop_dns();
        }
        self.apply_proxy();
        Ok(json!({"ok": true, "mode": self.mode()}))
    }

    pub fn settings(&self) -> Value {
        let conf = self.cfg.snapshot();
        let token = self.cfg.token();
        let hint: String = token.chars().take(8).collect();
        json!({
            "theme": conf.settings.theme,
            "start_protected": conf.settings.start_protected,
            "log_level": conf.settings.log_level,
            "listen": conf.settings.listen,
            "token_hint": hint,
            "version": VERSION,
            "uptime_s": now_secs() - self.started,
            "dry_run": self.dry_run,
            "privileged": has_admin_privileges() && !self.dry_run,
            "limited": !(has_admin_privileges() && !self.dry_run)
        })
    }

    pub fn set_settings(&self, payload: &Map<String, Value>) -> Result<(), String> {
        let current = self.cfg.snapshot().settings;
        if let Some(v) = payload.get("listen") {
            let incoming = v.as_str().unwrap_or("");
            if incoming != current.listen {
                return Err("listen address changes need a daemon restart".into());
            }
        }
        let mut next = current;
        if let Some(v) = payload.get("theme") {
            next.theme = v.as_str().unwrap_or("dark").to_string();
        }
        if let Some(v) = payload.get("log_level") {
            next.log_level = v.as_str().unwrap_or("info").to_string();
        }
        if let Some(v) = payload.get("start_protected") {
            next.start_protected = v.as_bool().unwrap_or(false);
        }
        self.cfg.update(|c| c.settings = next)?;
        Ok(())
    }

    // -- status / stats --------------------------------------------------
    pub fn status(&self) -> Value {
        let stats = self.activity.dns_stats();
        let conf = self.cfg.snapshot();
        let pstatus = self.proxy.status();
        let fw_counters = self.firewall.counters();
        let fw_packets: u64 = fw_counters.values().map(|(p, _)| *p).sum();
        let activity_dropped = self
            .activity
            .counters()
            .get("dropped_packets")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let apps_blocked = conf
            .firewall
            .apps
            .values()
            .filter(|v| v.as_str() == "block")
            .count();
        let proxy_endpoint = if conf.proxy.enabled {
            Some(format!("{}:{}", conf.proxy.host, conf.proxy.port))
        } else {
            None
        };
        let endpoints: Vec<String> = self
            .dns
            .lock()
            .unwrap()
            .as_ref()
            .map(|s| s.endpoints())
            .unwrap_or_default();
        let listen = self.cfg.with(|c| c.dns.listen.first().cloned().unwrap_or_default());
        let hijack = conf.dns.hijack && conf.protected;
        let dns_port = conf
            .dns
            .listen
            .first()
            .and_then(|e| e.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok()))
            .unwrap_or(5300);
        let redirect_port = listen
            .rsplit_once(':')
            .and_then(|(ip, _)| ip.parse::<std::net::Ipv4Addr>().ok())
            .map(|ip| {
                let mut octets = ip.octets();
                octets[3] = octets[3].saturating_add(1);
                format!("{}:{}", std::net::Ipv4Addr::from(octets), dns_port)
            })
            .unwrap_or(listen.clone());
        let admin_available = has_admin_privileges();
        let privileged = admin_available && !self.dry_run;
        // POSIX uid only exists on Unix; keep the string honest elsewhere.
        let running_as = if cfg!(unix) {
            format!("{} (uid {})", if euid() == 0 { "root" } else { "user" }, euid())
        } else {
            "user".to_string()
        };
        json!({
            "authed": true,
            "version": VERSION,
            "uptime_s": now_secs() - self.started,
            "protected": conf.protected,
            "mode": self.mode(),
            "privileged": privileged,
            "admin_available": admin_available,
            "dry_run": self.dry_run,
            "limited": !privileged,
            // "linux" / "macos" / "windows" — matches std::env::consts::OS.
            "platform": std::env::consts::OS,
            "features": {
                "linux_firewall": has_kernel_firewall() && privileged,
                "dns_hijack": has_kernel_firewall() && privileged,
                "transparent_proxy": has_kernel_firewall() && privileged,
                "encrypted_dns": true,
                "local_proxy": true
            },
            "running_as": running_as,
            "dns": {
                "enabled": conf.dns.enabled,
                "listening": endpoints,
                "listen": listen,
                "redirect": redirect_port,
                "block_mode": conf.dns.block_mode,
                "upstream": conf.dns.upstream.kind,
                "upstream_url": self.upstream.endpoint(),
                "hijack": hijack,
                "queries": stats.get("queries").cloned().unwrap_or(json!(0)),
                "blocked": stats.get("blocked").cloned().unwrap_or(json!(0)),
                "block_rate": stats.get("block_rate").cloned().unwrap_or(json!(0)),
                "last_hour": stats.get("last_hour").cloned().unwrap_or(json!({"total": 0, "blocked": 0})),
                "system_nameservers": system_nameservers()
            },
            "firewall": {
                "enabled": conf.firewall.enabled && conf.protected,
                "policy": conf.firewall.policy,
                "apps_blocked": apps_blocked,
                "dropped_packets": activity_dropped + fw_packets,
                "error": self.firewall.last_error(),
                "dry_run": self.dry_run,
                "available": Firewall::available()
            },
            "proxy": {
                "enabled": conf.proxy.enabled,
                "type": if conf.proxy.enabled { Some(conf.proxy.kind.clone()) } else { None },
                "endpoint": proxy_endpoint,
                "active_conns": pstatus.get("active").cloned().unwrap_or(json!(0)),
                "relayed": pstatus.get("relayed").cloned().unwrap_or(json!(0)),
                "last_error": pstatus.get("last_error").cloned().unwrap_or(Value::Null)
            },
            "bypass": {
                "enabled": conf.bypass.enabled,
                "provider": conf.bypass.provider,
                "prefer": conf.bypass.prefer,
                "last_selected": conf.bypass.last_selected
            },
            "host": {
                "kernel": kernel_release(),
                "os": os_name(),
                "rust": env!("CARGO_PKG_VERSION"),
                "uid": euid()
            }
        })
    }

    // -- bypass ----------------------------------------------------------
    fn apply_selected(&self, selected: &ProbeResult) -> Result<(), String> {
        let kind = selected.kind.as_str();
        let url = selected.url.as_str();
        // plain candidates are bare IPs, which the plain upstream accepts
        self.set_upstream(kind, url)?;
        let now = now_secs();
        self.cfg.update(|c| {
            c.bypass.last_selected = format!("{}:{}", kind, url);
            c.bypass.last_probe_at = now;
            if c.bypass.auto_select {
                c.bypass.enabled = true;
            }
            c.dns.enabled = true;
            c.dns.hijack = true;
            c.protected = true;
        })?;
        // Make sure the DNS server is running with the new upstream.
        let running = self.dns.lock().unwrap().is_some();
        if running {
            self.stop_dns();
        }
        self.start_dns();
        let _ = self.firewall.apply();
        Ok(())
    }

    pub fn bypass_status(&self) -> Value {
        let conf = self.cfg.snapshot();
        let mut value = self.bypass.status(&conf.bypass);
        if let Some(obj) = value.as_object_mut() {
            obj.insert("active".into(), json!(conf.bypass.enabled));
            obj.insert("dns_upstream".into(), json!(conf.dns.upstream));
            obj.insert("dns_hijack".into(), json!(conf.dns.hijack));
            obj.insert("protected".into(), json!(conf.protected));
        }
        value
    }

    pub fn bypass_update(&self, payload: &Map<String, Value>) -> Result<Value, String> {
        let mut bypass = self.cfg.snapshot().bypass;
        if let Some(v) = payload.get("prefer") {
            let prefer = v.as_str().unwrap_or("").trim().to_ascii_lowercase();
            if !matches!(prefer.as_str(), "doh" | "dot" | "plain" | "system") {
                return Err("prefer must be doh|dot|plain|system".into());
            }
            bypass.prefer = prefer;
        }
        if let Some(v) = payload.get("provider") {
            let provider = v.as_str().unwrap_or("").trim().to_ascii_lowercase();
            if !matches!(provider.as_str(), "auto" | "cloudflare" | "google" | "quad9" | "adguard" | "custom") {
                return Err("provider must be auto|cloudflare|google|quad9|adguard|custom".into());
            }
            bypass.provider = provider;
        }
        if let Some(v) = payload.get("custom_doh") {
            let url = v.as_str().unwrap_or("").trim().to_string();
            if !url.is_empty() && !url.starts_with("https://") {
                return Err("custom_doh must start with https://".into());
            }
            bypass.custom_doh = url;
        }
        if let Some(v) = payload.get("custom_dot") {
            let url = v.as_str().unwrap_or("").trim().to_string();
            if !url.is_empty() && !(url.starts_with("tls://") || !url.contains("://")) {
                return Err("custom_dot must be tls://host[:port]".into());
            }
            bypass.custom_dot = url;
        }
        if let Some(v) = payload.get("auto_select") {
            bypass.auto_select = v.as_bool().unwrap_or(true);
        }
        if let Some(v) = payload.get("probe_on_start") {
            bypass.probe_on_start = v.as_bool().unwrap_or(false);
        }
        if let Some(v) = payload.get("enabled") {
            bypass.enabled = v.as_bool().unwrap_or(false);
        }
        self.cfg.update(|c| c.bypass = bypass)?;
        if !self.cfg.snapshot().bypass.enabled {
            // disabling via POST /api/bypass should not tear down DNS; only flag off
        }
        Ok(self.bypass_status())
    }

    pub fn bypass_probe(&self, full: bool, apply: bool) -> Value {
        let conf = self.cfg.snapshot();
        let report = self.bypass.run_probe(&conf.bypass, full);
        let mut applied = false;
        let mut apply_error: Option<String> = None;
        let selected = report.selected.clone();
        let probes = report.probes.clone();
        let elapsed = report.elapsed_ms;
        let _ = self.cfg.update(|c| {
            c.bypass.last_probe_at = report.started_at;
        });
        if apply {
            if let Some(sel) = &selected {
                match self.apply_selected(sel) {
                    Ok(()) => applied = true,
                    Err(err) => apply_error = Some(err),
                }
            }
        }
        let mut status = self.bypass_status();
        if let Some(obj) = status.as_object_mut() {
            obj.insert("ok".into(), json!(true));
            obj.insert("probes".into(), json!(probes));
            obj.insert("selected".into(), json!(selected));
            obj.insert("elapsed_ms".into(), json!(elapsed));
            obj.insert("applied".into(), json!(applied));
            if let Some(err) = apply_error {
                obj.insert("apply_error".into(), json!(err));
            }
        }
        status
    }

    pub fn bypass_activate(&self) -> Result<Value, String> {
        let conf = self.cfg.snapshot();
        // Reuse a working selected probe if there is one, otherwise probe now.
        let existing = self.bypass.last_report().and_then(|(_, selected, _, _)| selected);
        let selected = match existing {
            Some(sel) if sel.ok => sel,
            _ => {
                let report = self.bypass.run_probe(&conf.bypass, false);
                let _ = self.cfg.update(|c| c.bypass.last_probe_at = report.started_at);
                report
                    .selected
                    .ok_or_else(|| "no working encrypted DNS endpoint found; try a custom resolver or TLS-wrapped proxy".to_string())?
            }
        };
        self.apply_selected(&selected)?;
        Ok(self.bypass_status())
    }

    pub fn bypass_disable(&self) -> Result<Value, String> {
        self.cfg.update(|c| {
            c.bypass.enabled = false;
        })?;
        Ok(self.bypass_status())
    }

    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn parse_test_target(raw: Option<&str>) -> Result<(String, u16), String> {
    let raw = raw.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("1.1.1.1:443");
    let raw = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("https://"))
        .unwrap_or(raw);
    let raw = raw.split('/').next().unwrap_or(raw);
    let (host, port) = if let Some(stripped) = raw.strip_prefix('[') {
        let end = stripped.find(']').ok_or_else(|| "bad IPv6 target".to_string())?;
        let host = &stripped[..end];
        let after = &stripped[end + 1..];
        let port = after
            .strip_prefix(':')
            .ok_or_else(|| "target must be host:port".to_string())?;
        (host.to_string(), port)
    } else {
        let (host, port) = raw
            .rsplit_once(':')
            .ok_or_else(|| "target must be host:port".to_string())?;
        (host.to_string(), port)
    };
    let port: u16 = port
        .parse()
        .map_err(|_| "target port must be 1-65535".to_string())?;
    if host.trim().is_empty() || port == 0 {
        return Err("target must be host:port".into());
    }
    Ok((host.trim().to_string(), port))
}

fn value_to_u16(value: &Value) -> Option<u16> {
    match value {
        Value::Number(n) => n.as_u64().and_then(|v| u16::try_from(v).ok()),
        Value::String(s) => s.trim().parse::<u16>().ok(),
        Value::Null => Some(0),
        _ => None,
    }
}
