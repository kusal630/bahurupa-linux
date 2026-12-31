//! Daemon wiring: config -> DNS, firewall, proxy, activity, HTTP API.

use rethink_core::activity::Activity;
use rethink_core::blocklists::{
    app_preset, app_preset_catalog, normalise, normalise_domain_rule, normalise_rewrite_domain,
    normalise_rewrite_target, BlocklistManager, CATEGORIES,
};
use rethink_core::bypass::{ProbeResult, BypassManager};
use rethink_core::config::{
    normalise_firewall_rule, random_token, rotation_cooldown_secs, AppBypass, BypassRollback,
    ConfigData, ConfigStore, ProxyProfile, RotationRecord, BLOCK_MODES, MODES,
};
use rethink_core::dns::server::{DnsHooks, DnsServer};
use rethink_core::dns::upstream::{system_nameservers, Upstream};
use rethink_core::dns::wire::qtype_name;
use rethink_core::firewall::{discover_apps, normalize_cidr, Firewall};
use rethink_core::geo::Geo;
use rethink_core::proxy::{
    fetch_public_ip_direct, fetch_public_ip_via_proxy, is_transport_proxy_error, parse_proxies,
    profiles_contain, verify_tunnel, TransparentProxy,
};
use rethink_core::util::{euid, has_admin_privileges, has_capability, has_kernel_firewall, kernel_release, now_secs, os_name, write_private_file};
use rethink_core::wireguard::{self, WireGuardManager};
use std::collections::HashMap;
use std::path::Path;
use serde_json::{json, Map, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
    pub wireguard: WireGuardManager,
    pub wg_dir: PathBuf,
    /// Private runtime state directory (`/var/lib/rethinkd` for system
    /// configs, config parent otherwise) used for durable activity/usage.
    state_dir: PathBuf,
    state_flush_at: Mutex<i64>,
    pub dns: Mutex<Option<DnsServer>>,
    pub last_proxy_test: Mutex<Option<Value>>,
    pub public_ip: Mutex<Option<Value>>,
    /// Last observed public IP / probe error for every saved profile, keyed by
    /// the stable profile key so duplicate exits can be detected and shown.
    profile_ips: Mutex<HashMap<String, Value>>,
    profile_probe_busy: AtomicBool,
    profile_probe_at: Mutex<i64>,
    rotation_busy: AtomicBool,
    usage: Mutex<AppUsageMonitor>,
    /// Last observed packet counter per firewall-blocked UID so the daemon can
    /// emit firewall drop events for the Activity feed.
    fw_blocked_seen: Mutex<HashMap<u32, u64>>,
    /// Last observed iptables packet/byte counters per custom firewall rule.
    fw_rule_seen: Mutex<HashMap<String, (u64, u64)>>,
    pub started: i64,
    pub dry_run: bool,
    pub verbose: bool,
    stop: AtomicBool,
}

#[derive(Default)]
struct AppUsageMonitor {
    last_sample: i64,
    samples: Vec<Value>,
    dirty: bool,
}

fn load_activity_state(activity: &Activity, state_dir: &Path, log_size: usize) -> bool {
    let path = state_dir.join("activity-state.json");
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return false;
    };
    match serde_json::from_str::<Value>(&raw) {
        Ok(value) => {
            let restored = activity.restore(&value, log_size);
            if !restored {
                eprintln!("state: ignoring incompatible activity state at {}", path.display());
            }
            restored
        }
        Err(err) => {
            eprintln!("state: ignoring corrupt activity state at {} ({err})", path.display());
            false
        }
    }
}

fn load_usage_state(state_dir: &Path) -> AppUsageMonitor {
    let path = state_dir.join("usage-state.json");
    let mut monitor = AppUsageMonitor::default();
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return monitor;
    };
    let Ok(value) = serde_json::from_str::<Value>(&raw) else {
        eprintln!("state: ignoring corrupt app usage state at {}", path.display());
        return monitor;
    };
    if let Some(last) = value["last_sample"].as_i64() {
        monitor.last_sample = last;
    }
    if let Some(samples) = value["samples"].as_array() {
        monitor.samples = samples.iter().rev().take(120).rev().cloned().collect();
    }
    monitor
}

impl Daemon {
    pub fn new(config_path: PathBuf, dry_run: bool, verbose: bool) -> Arc<Self> {
        let wg_dir = config_path
            .parent()
            .map(|p| p.join("wireguard"))
            .unwrap_or_else(|| PathBuf::from("wireguard"));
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
        let state_dir = data_dir.clone();
        let log_size = cfg.with(|c| c.dns.log_size);
        let activity = Arc::new(Activity::new(log_size));
        load_activity_state(&activity, &state_dir, log_size);
        let geo = Arc::new(Geo::new());
        let blocklists = Arc::new(BlocklistManager::new(cache_dir));
        let upstream = Arc::new(Upstream::new());
        let firewall = Arc::new(Firewall::new(cfg.clone(), dry_run));
        firewall.set_listener_ready(false, false);
        let proxy = Arc::new(TransparentProxy::new(cfg.clone(), activity.clone(), blocklists.clone()));
        let bypass = Arc::new(BypassManager::new());

        let usage_monitor = load_usage_state(&state_dir);
        let daemon = Arc::new(Self {
            cfg,
            activity,
            geo,
            blocklists,
            upstream,
            firewall,
            proxy,
            bypass,
            wireguard: WireGuardManager::new(),
            wg_dir,
            state_dir,
            state_flush_at: Mutex::new(0),
            dns: Mutex::new(None),
            last_proxy_test: Mutex::new(None),
            public_ip: Mutex::new(None),
            profile_ips: Mutex::new(HashMap::new()),
            profile_probe_busy: AtomicBool::new(false),
            profile_probe_at: Mutex::new(0),
            rotation_busy: AtomicBool::new(false),
            usage: Mutex::new(usage_monitor),
            fw_blocked_seen: Mutex::new(HashMap::new()),
            fw_rule_seen: Mutex::new(HashMap::new()),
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
        // Background-fetch any missing blocklists once the real daemon starts
        // (dry-run/tests never touch the network). Fresh installs get usable
        // category counts without requiring a manual refresh first.
        if !self.dry_run
            && std::env::var("RETHINK_NO_BLOCKLIST_AUTOREFRESH").ok().as_deref() != Some("1")
        {
            let startup_conf = self.cfg.snapshot();
            let need = CATEGORIES
                .iter()
                .any(|c| self.blocklists.category_count(c.id) == 0)
                || startup_conf
                    .blocklists
                    .custom
                    .iter()
                    .any(|e| self.blocklists.custom_count(&e.id) == 0);
            if need {
                let cfg = self.cfg.clone();
                let mgr = self.blocklists.clone();
                std::thread::spawn(move || {
                    let _ = refresh_lists(&cfg, &mgr, true);
                });
            }
        }
        // Bind every configured local listener before any kernel redirect is
        // installed. A port conflict must fail startup cleanly instead of
        // leaving the machine pointed at a dead DNS/proxy port.
        if self.cfg.snapshot().dns.enabled {
            if let Err(err) = self.start_dns() {
                self.stop_dns();
                self.proxy.stop();
                self.firewall.set_listener_ready(false, false);
                return Err(format!(
                    "DNS listener could not start: {err}. Check `dns.listen` in the config; free the port or stop the process using it."
                ));
            }
        } else {
            self.stop_dns();
        }
        let conf = self.cfg.snapshot();
        if conf.proxy.enabled {
            if let Err(err) = self.ensure_active_wireguard() {
                eprintln!("wireguard: {err}");
            }
            let active_wg = conf
                .proxy
                .profiles
                .iter()
                .find(|p| p.wireguard && profile_matches_active(&conf.proxy, p))
                .cloned();
            if let Some(p) = active_wg {
                if let Err(err) = self.verify_wireguard_profile(&p) {
                    eprintln!("wireguard: {err}");
                    self.wireguard.stop(&p.wg_id);
                    let _ = self.cfg.update(|c| c.proxy.enabled = false);
                    eprintln!(
                        "proxy: disabled because its WireGuard tunnel is unreachable on this network (protection/DNS stays on)"
                    );
                }
            }
        }
        let conf = self.cfg.snapshot();
        if conf.proxy.enabled && conf.proxy.listen_port() != 0 {
            let port = conf.proxy.listen_port();
            if let Err(err) = self.proxy.start(port) {
                self.stop_dns();
                self.proxy.stop();
                self.firewall.set_listener_ready(false, false);
                return Err(format!(
                    "transparent proxy listener could not start: {err}. Check `proxy.local_port` (currently {port}); another process may be using that port."
                ));
            }
            self.firewall.set_listener_ready(
                self.cfg.snapshot().dns.enabled && self.dns.lock().unwrap().is_some(),
                true,
            );
        } else {
            self.proxy.stop();
            let dns_ready = self.cfg.snapshot().dns.enabled && self.dns.lock().unwrap().is_some();
            self.firewall.set_listener_ready(dns_ready, false);
        }
        Ok(())
    }

    /// Apply kernel redirects only after DNS, proxy and the HTTP API are all
    /// bound. Any partial failure rolls back our own rules.
    pub fn apply_firewall_after_start(&self) -> Result<(), String> {
        if !self.dry_run {
            if let Err(err) = rethink_core::firewall::ensure_tailscale_forwarding() {
                eprintln!(
                    "tailscale: IPv4/IPv6 forwarding not enabled ({err}); tailnet private-subnet/exit routes may not forward"
                );
            }
        }
        if let Err(err) = self.firewall.apply() {
            eprintln!("firewall: apply failed, rolling back own rules ({err})");
            if let Err(clear_err) = self.firewall.clear() {
                eprintln!("firewall: rollback cleanup failed: {clear_err}");
            }
            return Err(err);
        }
        Ok(())
    }

    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
        self.flush_state(true);
        // Remove kernel redirects first so even a slow listener shutdown never
        // leaves traffic pointed at a dead port.
        if self.dry_run || Firewall::available() {
            if let Err(err) = self.firewall.clear() {
                eprintln!("firewall: cleanup on shutdown failed: {err}");
            }
        }
        self.wireguard.stop_all();
        self.stop_dns();
        self.proxy.stop();
        self.firewall.set_listener_ready(false, false);
    }

    /// Ensure the helper process backing the currently active WireGuard
    /// profile is running (no-op for non-WireGuard proxies).
    fn ensure_active_wireguard(&self) -> Result<(), String> {
        let conf = self.cfg.snapshot();
        let Some(profile) = conf
            .proxy
            .profiles
            .iter()
            .find(|p| profile_matches_active(&conf.proxy, p))
            .cloned()
        else {
            return Ok(());
        };
        if !profile.wireguard {
            return Ok(());
        }
        self.ensure_wireguard_profile(&profile)
    }

    fn ensure_wireguard_profile(&self, profile: &ProxyProfile) -> Result<(), String> {
        if !profile.wireguard {
            return Ok(());
        }
        let id = profile.wg_id.as_str();
        if id.is_empty() {
            return Err(format!("profile {} is missing its WireGuard id", profile.name));
        }
        let path = wireguard::config_path(&self.wg_dir, id)?;
        self.wireguard.ensure(id, &path, profile.port)
    }

    /// Start a WireGuard profile's userspace helper and prove the tunnel
    /// actually carries traffic (public-IP fetch through the loopback SOCKS5
    /// listener). A helper can listen locally even when the provider endpoint
    /// is blocked by a firewall (for example FortiGate blocking WireGuard UDP),
    /// so the listener alone is not enough to safely switch exits.
    fn verify_wireguard_profile(&self, profile: &ProxyProfile) -> Result<String, String> {
        if !profile.wireguard {
            return Ok(String::new());
        }
        self.ensure_wireguard_profile(profile)?;
        fetch_public_ip_via_proxy(
            &profile.kind,
            &profile.host,
            profile.port,
            &profile.username,
            &profile.password,
            Duration::from_secs(8),
        )
        .map_err(|err| {
            format!(
                "WireGuard profile “{}” did not pass traffic through its tunnel ({err}). \
                 This network/firewall may block WireGuard UDP or the provider endpoint; the previously active exit was kept. \
                 On filtered/college Wi-Fi use the Cloudflare WARP MASQUE profile installed by rethink-warp-helper instead.",
                if profile.name.is_empty() { "unnamed" } else { &profile.name }
            )
        })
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
            &conf.domains.rewrites,
        );
    }

    pub fn matcher(&self, name: &str) -> Option<String> {
        let protected = self.cfg.with(|c| c.protected);
        if !protected {
            return None;
        }
        let domain = normalise(name)?;
        if self.blocklists.is_allowed(&domain) {
            return None;
        }
        let rules = self.cfg.with(|c| c.firewall.rules.clone());
        if let Some(rule) = rethink_core::config::match_domain_firewall_rule(&rules, &domain, None) {
            if rule.action == "allow" {
                return None;
            }
            return Some(format!("rule:{}", rule.id));
        }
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

    pub fn start_dns(&self) -> Result<(), String> {
        self.stop_dns();
        let conf = self.cfg.snapshot();
        if conf.dns.listen.is_empty() {
            return Err("dns.listen is empty while DNS filtering is enabled".into());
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
            return Err(
                "no usable dns.listen address (port < 1024 needs root or CAP_NET_BIND_SERVICE)".into(),
            );
        }
        let cfg = self.cfg.clone();
        let blocklists = self.blocklists.clone();
        let activity = self.activity.clone();
        let geo = self.geo.clone();
        let matcher: rethink_core::dns::server::Matcher =
            Arc::new(move |name: &str, uid: Option<u32>| {
                let (protected, dns_bypass, preset, rules) = cfg.with(|c| {
                    let key = uid.map(|u| u.to_string());
                    let bypass = key
                        .as_ref()
                        .and_then(|k| c.firewall.app_bypass.get(k))
                        .map(|b| b.dns)
                        .unwrap_or(false);
                    let preset = key
                        .as_ref()
                        .and_then(|k| c.firewall.app_presets.get(k))
                        .cloned();
                    (c.protected, bypass, preset, c.firewall.rules.clone())
                });
                if !protected {
                    return None;
                }
                let domain = normalise(name)?;
                if dns_bypass {
                    return None;
                }
                if blocklists.is_allowed(&domain) {
                    return None;
                }
                if let Some(rule) =
                    rethink_core::config::match_domain_firewall_rule(&rules, &domain, uid)
                {
                    if rule.action == "allow" {
                        return None;
                    }
                    return Some(format!("rule:{}", rule.id));
                }
                blocklists.check_for_app(&domain, preset.as_deref(), dns_bypass)
            });
        let on_query_act = activity.clone();
        let on_query: rethink_core::dns::server::QueryHook =
            Arc::new(move |name: &str, qtype: u16, client: &str, blocked: bool, reason: Option<&str>| {
                // Resolve the originating process for every query using the
                // short-lived procfs socket cache so Statistics can show which
                // app requested allowed and blocked domains alike.
                let source = rethink_core::procfs::app_for_client(client);
                on_query_act.dns_query_with_app(
                    name,
                    &qtype_name(qtype),
                    client,
                    blocked,
                    reason,
                    source.as_ref().map(|a| a.name.as_str()),
                    source.as_ref().and_then(|a| a.uid),
                );
            });
        let on_answers_geo = geo.clone();
        let on_answers: rethink_core::dns::server::AnswersHook =
            Arc::new(move |_name: &str, ips: Vec<String>| {
                on_answers_geo.record(&ips);
            });
        let rewrite_lists = self.blocklists.clone();
        let cfg_rewrite = self.cfg.clone();
        let rewrite: rethink_core::dns::server::RewriteHook = Arc::new(move |name: &str| {
            if !cfg_rewrite.with(|c| c.protected) {
                return None;
            }
            rewrite_lists.rewrite_target(name)
        });
        let server = DnsServer::new(
            endpoints.clone(),
            self.upstream.clone(),
            DnsHooks {
                matcher,
                on_query,
                on_answers: Some(on_answers),
                rewrite: Some(rewrite),
            },
            &conf.dns.block_mode,
        );
        match server.start() {
            Ok(()) => {
                *self.dns.lock().unwrap() = Some(server);
                self.firewall.set_dns_listener_ready(true);
                Ok(())
            }
            Err(err) => {
                self.firewall.set_dns_listener_ready(false);
                Err(format!("cannot bind {}: {err}", endpoints.join(", ")))
            }
        }
    }

    pub fn stop_dns(&self) {
        self.firewall.set_dns_listener_ready(false);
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
        let previous = self.mode();
        let dns_on = mode == "both" || mode == "dns";
        let fw_on = mode == "both" || mode == "firewall";
        if !dns_on && self.cfg.snapshot().bypass.enabled {
            // Turning the DNS module off disarms the bypass profile too, so it
            // cannot silently re-arm later or keep showing as armed with no DNS.
            let protected = self.cfg.snapshot().protected;
            self.bypass_disable_inner(Some(protected))?;
        }
        self.cfg.update(|c| {
            c.dns.enabled = dns_on;
            c.firewall.enabled = fw_on;
        })?;
        let mut dns_error = None;
        if dns_on {
            let running = self.dns.lock().unwrap().is_some();
            if !running {
                if let Err(err) = self.start_dns() {
                    dns_error = Some(err);
                }
            }
        } else {
            self.stop_dns();
        }
        let _ = self.firewall.apply();
        if previous != mode {
            let label = match mode.as_str() {
                "both" => "DNS + firewall",
                "dns" => "DNS only",
                "firewall" => "Firewall only",
                other => other,
            };
            self.activity
                .system_event(&format!("Filtering mode set to {label}"));
        }
        match dns_error {
            Some(err) => Err(format!("DNS listener could not start: {err}")),
            None => Ok(()),
        }
    }

    pub fn set_protected(&self, on: bool) -> Result<(), String> {
        if !on && self.cfg.snapshot().bypass.enabled {
            // Disabling protection must not leave the bypass profile claiming
            // "armed — encrypted DNS + hijack active". Disarm it while keeping
            // protection off (rollback's stored `protected` is overridden).
            self.bypass_disable_inner(Some(false))?;
            return Ok(());
        }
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

    fn set_upstream_raw(&self, kind: &str, url: &str) -> Result<(), String> {
        self.upstream.configure(kind, url)?;
        let kind = kind.trim().to_ascii_lowercase();
        let url = url.trim().to_string();
        self.cfg.update(|c| {
            c.dns.upstream.kind = kind;
            c.dns.upstream.url = url;
        })
    }

    pub fn set_upstream(&self, kind: &str, url: &str) -> Result<(), String> {
        self.set_upstream_raw(kind, url)?;
        // If the user manually switches the DNS upstream while a bypass profile
        // is armed, the selected bypass resolver is no longer in use. Disarm
        // bypass (without restoring the old upstream they just replaced) so the
        // UI stops reporting "BYPASS ARMED".
        let conf = self.cfg.snapshot();
        if conf.bypass.enabled {
            let selected = conf.bypass.last_selected.trim();
            let current = format!(
                "{}:{}",
                conf.dns.upstream.kind.trim(),
                conf.dns.upstream.url.trim()
            );
            if selected != current {
                let paused_rotation = conf.proxy.rotation.enabled;
                self.cfg.update(|c| {
                    c.bypass.enabled = false;
                    c.bypass.paused_rotation = paused_rotation;
                    c.bypass.rollback = None;
                    c.proxy.rotation.enabled = false;
                    c.proxy.rotation.next_at = 0;
                    c.proxy.enabled = false;
                })?;
                self.wireguard.stop_all();
                let _ = self.apply_proxy();
                let _ = self.firewall.apply();
                *self.public_ip.lock().unwrap() = None;
            }
        }
        Ok(())
    }

    pub fn add_domain_rule(&self, domain: &str, action: &str) -> Result<(), String> {
        if action != "block" && action != "allow" {
            return Err("action must be block|allow".into());
        }
        let rule = normalise_domain_rule(domain)?;
        self.cfg.update(|c| {
            c.domains.block.retain(|d| d != &rule);
            c.domains.allow.retain(|d| d != &rule);
            if action == "block" {
                c.domains.block.push(rule.clone());
            } else {
                c.domains.allow.push(rule.clone());
            }
        })?;
        self.reconfigure_blocklists();
        Ok(())
    }

    pub fn remove_domain_rule(&self, domain: &str) {
        let rule = normalise_domain_rule(domain)
            .unwrap_or_else(|_| domain.trim().to_ascii_lowercase());
        let _ = self.cfg.update(|c| {
            c.domains.block.retain(|d| d != &rule);
            c.domains.allow.retain(|d| d != &rule);
        });
        self.reconfigure_blocklists();
    }

    pub fn set_rewrite(&self, domain: &str, target: &str) -> Result<String, String> {
        let key = normalise_rewrite_domain(domain)?;
        let ip = normalise_rewrite_target(target)?;
        self.cfg.update(|c| {
            c.domains.rewrites.insert(key.clone(), ip.clone());
        })?;
        self.reconfigure_blocklists();
        Ok(key)
    }

    pub fn remove_rewrite(&self, domain: &str) -> Result<(), String> {
        let key = normalise_rewrite_domain(domain)
            .unwrap_or_else(|_| domain.trim().to_ascii_lowercase());
        let mut removed = false;
        self.cfg.update(|c| {
            removed = c.domains.rewrites.remove(&key).is_some();
        })?;
        self.reconfigure_blocklists();
        if removed { Ok(()) } else { Err("rewrite not found".into()) }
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
        let explicit = conf.firewall.apps.clone();
        let mut apps = discover_apps(&policy, &explicit);
        let counters = self.firewall.counters();
        let blocked_counts = self.activity.blocked_counts_by_uid();
        let recent_blocked = self.activity.recent_blocked_by_uid(4);
        let recent_queries = self.activity.recent_queries_by_uid(25);
        let query_counts = self.activity.query_counts_by_uid();
        let recent_events = self.activity.recent_events_by_uid(12);
        for app in apps.iter_mut() {
            if let Some(obj) = app.as_object_mut() {
                let uid = obj.get("uid").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                let action = obj.get("action").and_then(|v| v.as_str()).unwrap_or("allow").to_string();
                let (packets, bytes) = counters.get(&uid).copied().unwrap_or((0, 0));
                let key = uid.to_string();
                let preset = conf.firewall.app_presets.get(&key).cloned().unwrap_or_default();
                let bypass = conf.firewall.app_bypass.get(&key).copied().unwrap_or_default();
                let recent = recent_blocked.get(&uid).cloned().unwrap_or_default();
                obj.insert("packets".into(), json!(packets));
                obj.insert("dropped".into(), json!(if action == "block" { packets } else { 0 }));
                obj.insert("bytes".into(), json!(bytes));
                obj.insert("preset".into(), json!(preset));
                obj.insert(
                    "bypass".into(),
                    json!({
                        "dns": bypass.dns,
                        "firewall": bypass.firewall,
                        "proxy": bypass.proxy,
                        "hijack": bypass.hijack,
                        "all": bypass.all(),
                        "any": bypass.any(),
                    }),
                );
                obj.insert(
                    "blocked_queries".into(),
                    json!(blocked_counts.get(&uid).copied().unwrap_or(0)),
                );
                obj.insert("recent_blocked".into(), json!(recent));
                obj.insert(
                    "recent_queries".into(),
                    json!(recent_queries.get(&uid).cloned().unwrap_or_default()),
                );
                let (allowed_queries, blocked_queries_log) =
                    query_counts.get(&uid).copied().unwrap_or((0, 0));
                obj.insert("allowed_queries".into(), json!(allowed_queries));
                obj.insert("retained_blocked_queries".into(), json!(blocked_queries_log));
                obj.insert(
                    "recent_events".into(),
                    json!(recent_events.get(&uid).cloned().unwrap_or_default()),
                );
            }
        }
        let rule_stats = self.activity.rule_stats();
        let rule_counters = self.firewall.rule_counters();
        let rules: Vec<Value> = conf
            .firewall
            .rules
            .iter()
            .map(|r| firewall_rule_json(r, &rule_stats, &rule_counters))
            .collect();
        json!({
            "policy": policy,
            "apps": apps,
            "block_quic": conf.firewall.block_quic,
            "ip_denylist": conf.firewall.ip_denylist,
            "rules": rules,
            "presets": app_preset_catalog()
        })
    }

    /// List custom firewall rules with their blocked query/traffic counters,
    /// kernel packet counters and recent blocked items.
    pub fn firewall_rules_status(&self) -> Value {
        let conf = self.cfg.snapshot();
        let rule_stats = self.activity.rule_stats();
        let rule_counters = self.firewall.rule_counters();
        let rules: Vec<Value> = conf
            .firewall
            .rules
            .iter()
            .map(|r| firewall_rule_json(r, &rule_stats, &rule_counters))
            .collect();
        json!({
            "rules": rules,
            "count": rules.len(),
            "dry_run": self.dry_run
        })
    }

    /// Create a new custom firewall rule or update an existing one.
    pub fn upsert_firewall_rule(
        &self,
        payload: &Map<String, Value>,
        path_id: Option<&str>,
    ) -> Result<Value, String> {
        let current = self.cfg.snapshot().firewall.rules;
        let replacing = if let Some(pid) = path_id {
            let pid = pid.trim();
            if !current.iter().any(|r| r.id == pid) {
                return Err(format!("not found: firewall rule '{pid}'"));
            }
            Some(pid.to_string())
        } else if let Some(id) = payload.get("id").and_then(|v| v.as_str()) {
            let id = id.trim();
            if !id.is_empty() && current.iter().any(|r| r.id == id) {
                Some(id.to_string())
            } else {
                None
            }
        } else {
            None
        };
        let base = replacing
            .as_ref()
            .and_then(|id| current.iter().find(|r| &r.id == id))
            .cloned()
            .unwrap_or_default();
        let mut rule = base;
        if let Some(v) = payload.get("id") {
            let id = v
                .as_str()
                .ok_or_else(|| "id must be a string".to_string())?;
            if path_id.is_none() {
                rule.id = id.trim().to_string();
            } else {
                rule.id = path_id.unwrap_or("").to_string();
            }
        } else if let Some(pid) = path_id {
            rule.id = pid.to_string();
        }
        if let Some(v) = payload.get("name") {
            rule.name = v
                .as_str()
                .ok_or_else(|| "name must be a string".to_string())?
                .to_string();
        }
        if let Some(v) = payload.get("enabled") {
            rule.enabled = v
                .as_bool()
                .ok_or_else(|| "enabled must be a boolean".to_string())?;
        }
        if let Some(v) = payload.get("action") {
            rule.action = v
                .as_str()
                .ok_or_else(|| "action must be a string".to_string())?
                .to_string();
        }
        if let Some(v) = payload.get("protocol") {
            rule.protocol = v
                .as_str()
                .ok_or_else(|| "protocol must be a string".to_string())?
                .to_string();
        }
        if let Some(v) = payload.get("note") {
            rule.note = v
                .as_str()
                .ok_or_else(|| "note must be a string".to_string())?
                .to_string();
        }
        if let Some(v) = payload.get("app_uids") {
            rule.app_uids = parse_u32_list(v, "app_uids")?;
        }
        if let Some(v) = payload.get("domains") {
            rule.domains = parse_string_list(v, "domains")?;
        }
        if let Some(v) = payload.get("ips") {
            rule.ips = parse_string_list(v, "ips")?;
        }
        if let Some(v) = payload.get("ports") {
            rule.ports = parse_u16_list(v, "ports")?;
        }
        if replacing.is_none()
            && rule.name.trim().is_empty()
            && payload.get("name").is_none()
        {
            rule.name = rule
                .domains
                .first()
                .cloned()
                .or_else(|| rule.ips.first().cloned())
                .unwrap_or_else(|| "Rule".to_string());
        }
        let normalized = normalise_firewall_rule(rule, &current, replacing.as_deref())?;
        let target_id = replacing.clone().unwrap_or_else(|| normalized.id.clone());
        let saved = normalized.clone();
        self.cfg.update(|c| {
            if let Some(pos) = c.firewall.rules.iter().position(|r| r.id == target_id) {
                c.firewall.rules[pos] = saved;
            } else {
                c.firewall.rules.push(saved);
            }
        })?;
        let _ = self.firewall.apply();
        Ok(self.firewall_rules_status())
    }

    pub fn delete_firewall_rule(&self, id: &str) -> Result<(), String> {
        let exists = self.cfg.with(|c| c.firewall.rules.iter().any(|r| r.id == id));
        if !exists {
            return Err(format!("not found: firewall rule '{id}'"));
        }
        self.cfg.update(|c| c.firewall.rules.retain(|r| r.id != id))?;
        let _ = self.firewall.apply();
        Ok(())
    }

    pub fn set_firewall_rule_enabled(&self, id: &str, enabled: bool) -> Result<(), String> {
        let exists = self.cfg.with(|c| c.firewall.rules.iter().any(|r| r.id == id));
        if !exists {
            return Err(format!("not found: firewall rule '{id}'"));
        }
        self.cfg.update(|c| {
            if let Some(rule) = c.firewall.rules.iter_mut().find(|r| r.id == id) {
                rule.enabled = enabled;
            }
        })?;
        let _ = self.firewall.apply();
        Ok(())
    }

    /// Update firewall-wide options (QUIC block, IP denylist).
    pub fn configure_firewall(&self, payload: &Map<String, Value>) -> Result<(), String> {
        let mut block_quic = None;
        if let Some(v) = payload.get("block_quic") {
            let b = v.as_bool().ok_or_else(|| "block_quic must be a boolean".to_string())?;
            block_quic = Some(b);
        }
        let mut denylist = None;
        if let Some(v) = payload.get("ip_denylist") {
            let list = parse_string_list(v, "ip_denylist")?;
            let mut normalized = Vec::new();
            for raw in list {
                let (_, cidr) = normalize_cidr(&raw)
                    .ok_or_else(|| format!("invalid IP/CIDR in ip_denylist: {raw}"))?;
                if !normalized.contains(&cidr) {
                    normalized.push(cidr);
                }
            }
            if normalized.len() > 512 {
                return Err("ip_denylist supports at most 512 entries".into());
            }
            denylist = Some(normalized);
        }
        if block_quic.is_none() && denylist.is_none() {
            return Err("expected block_quic and/or ip_denylist".into());
        }
        self.cfg.update(|c| {
            if let Some(v) = block_quic {
                c.firewall.block_quic = v;
            }
            if let Some(list) = &denylist {
                c.firewall.ip_denylist = list.clone();
            }
        })?;
        let _ = self.firewall.apply();
        Ok(())
    }

    /// Root/systemd and per-user login autostart status.
    pub fn service_status(&self) -> Value {
        crate::install::service_status_value()
    }

    /// Turn the root system service boot autostart or per-user login autostart
    /// on/off. Root changes require this daemon to run as root; the app uses
    /// `pkexec rethinkd --service-autostart on|off` when the API daemon is not
    /// privileged.
    pub fn configure_service_autostart(&self, payload: &Map<String, Value>) -> Result<Value, String> {
        let target = payload
            .get("target")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if target != "root" && target != "user" {
            return Err("target must be root|user".into());
        }
        let enabled = payload
            .get("enabled")
            .and_then(|v| v.as_bool())
            .ok_or_else(|| "enabled must be a boolean".to_string())?;
        let message = if target == "root" {
            crate::install::set_system_service_autostart(enabled, self.dry_run)?
        } else {
            if cfg!(unix) && euid() == 0 && !self.dry_run {
                return Err(
                    "per-user login autostart must be changed from the desktop user session".into(),
                );
            }
            if enabled {
                let bin = std::env::current_exe()
                    .ok()
                    .and_then(|p| p.canonicalize().ok())
                    .unwrap_or_else(|| PathBuf::from("rethinkd"));
                let config = self.cfg.path().to_path_buf();
                crate::install::install_user_autostart(&bin, &config, true, self.dry_run)?
            } else {
                crate::install::disable_user_autostart(self.dry_run)?
            }
        };
        Ok(json!({"ok": true, "message": message, "service": self.service_status()}))
    }

    /// Sample per-app connection/process counts and firewall byte counters at
    /// most once every 5 seconds, keeping a 10-minute ring for the UI.
    pub fn sample_app_usage(&self, now: i64, force: bool) -> bool {
        {
            let u = self.usage.lock().unwrap();
            if !force && u.last_sample > 0 && now - u.last_sample < 5 {
                return false;
            }
        }
        let current = self.apps();
        let all = current["apps"].as_array().cloned().unwrap_or_default();
        // Turn rising packet counters on blocked app rules into Activity
        // events so firewall-only mode is visible in Logs & Activity too.
        {
            let mut seen = self.fw_blocked_seen.lock().unwrap();
            let mut present = Vec::new();
            for app in &all {
                if app["action"].as_str() != Some("block") {
                    continue;
                }
                let uid = app["uid"].as_u64().unwrap_or(0) as u32;
                let packets = app["packets"].as_u64().unwrap_or(0);
                let prev = seen.get(&uid).copied().unwrap_or(0);
                if packets > prev {
                    let name = app["name"].as_str().unwrap_or("");
                    self.activity.firewall_event(uid, name, packets - prev);
                }
                present.push(uid);
                if packets == 0 {
                    seen.remove(&uid);
                } else {
                    seen.insert(uid, packets);
                }
            }
            seen.retain(|uid, _| present.contains(uid));
        }
        // Attribute rising custom-rule iptables counters to per-rule Activity.
        {
            let counters = self.firewall.rule_counters();
            let active_ids: Vec<String> = self
                .cfg
                .with(|c| c.firewall.rules.iter().map(|r| r.id.clone()).collect());
            let mut seen = self.fw_rule_seen.lock().unwrap_or_else(|e| e.into_inner());
            for id in &active_ids {
                let (packets, bytes) = counters.get(id).copied().unwrap_or((0, 0));
                let (prev_p, prev_b) = seen.get(id).copied().unwrap_or((0, 0));
                if packets > prev_p {
                    self.activity.firewall_rule_event(
                        id,
                        packets - prev_p,
                        bytes.saturating_sub(prev_b),
                    );
                }
                if packets == 0 {
                    seen.remove(id);
                } else {
                    seen.insert(id.clone(), (packets, bytes));
                }
            }
            seen.retain(|id, _| active_ids.contains(id));
        }
        let active: Vec<&Value> = all
            .iter()
            .filter(|a| {
                a["running"].as_bool().unwrap_or(false)
                    || a["conns"].as_u64().unwrap_or(0) > 0
                    || a["processes"].as_u64().unwrap_or(0) > 0
            })
            .collect();
        let apps: Vec<Value> = active
            .iter()
            .take(24)
            .map(|a| {
                json!({
                    "uid": a["uid"], "name": a["name"], "action": a["action"],
                    "conns": a["conns"], "processes": a["processes"],
                    "packets": a["packets"], "bytes": a["bytes"]
                })
            })
            .collect();
        let total_conns: u64 = active
            .iter()
            .map(|a| a["conns"].as_u64().unwrap_or(0))
            .sum();
        let mut u = self.usage.lock().unwrap_or_else(|e| e.into_inner());
        u.last_sample = now;
        u.dirty = true;
        u.samples.push(json!({
            "ts": now,
            "total_conns": total_conns,
            "app_count": active.len(),
            "apps": apps
        }));
        if u.samples.len() > 120 {
            let skip = u.samples.len() - 120;
            u.samples.drain(0..skip);
        }
        true
    }

    pub fn usage_tick(&self, now: i64) {
        let _ = self.sample_app_usage(now, false);
        self.flush_state(false);
    }

    fn activity_state_path(&self) -> PathBuf {
        self.state_dir.join("activity-state.json")
    }

    fn usage_state_path(&self) -> PathBuf {
        self.state_dir.join("usage-state.json")
    }

    /// Persist activity logs/stats and app-usage samples. Dirty flags are only
    /// cleared after a successful atomic write, so a transient error retries
    /// on the next maintenance tick and state is not lost on shutdown.
    pub fn flush_state(&self, force: bool) {
        let now = now_secs();
        if !force {
            let last = self
                .state_flush_at
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if now - *last < 2 {
                return;
            }
        }
        *self
            .state_flush_at
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = now;
        if let Some(value) = self.activity.snapshot_if_dirty() {
            let text = serde_json::to_vec(&value).unwrap_or_default();
            if let Err(err) = write_private_file(&self.activity_state_path(), &text) {
                self.activity.mark_dirty();
                eprintln!("state: failed to save activity: {err}");
            }
        }
        let usage_json = {
            let mut u = self.usage.lock().unwrap_or_else(|e| e.into_inner());
            if u.dirty {
                u.dirty = false;
                Some(json!({"version": 1, "last_sample": u.last_sample, "samples": u.samples}))
            } else {
                None
            }
        };
        if let Some(value) = usage_json {
            let text = serde_json::to_vec(&value).unwrap_or_default();
            if let Err(err) = write_private_file(&self.usage_state_path(), &text) {
                let mut u = self.usage.lock().unwrap_or_else(|e| e.into_inner());
                u.dirty = true;
                eprintln!("state: failed to save app usage: {err}");
            }
        }
    }

    /// Per-app network monitor: active sockets/processes sampled from `/proc`
    /// plus kernel firewall packet/byte counters for explicit app rules.
    /// Linux does not expose per-UID byte counters for unruled traffic without
    /// eBPF/nft accounting, so bytes are honestly reported as counter data.
    pub fn apps_usage(&self) -> Value {
        let now = now_secs();
        self.sample_app_usage(now, false);
        let current = self.apps();
        let u = self.usage.lock().unwrap();
        json!({
            "timestamp": now,
            "sample_interval_s": 5,
            "history_capacity": 120,
            "note": "Connections/processes sampled from /proc; packets/bytes are iptables counters for apps with explicit rules",
            "apps": current["apps"],
            "presets": current["presets"],
            "recent_queries": self.activity.recent_queries(80),
            "samples": u.samples
        })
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

    /// Update a per-app policy rule, privacy preset and/or layer bypasses in
    /// one atomic config write. Every setting is persisted to config.json.
    pub fn set_app_config(
        &self,
        uid: u32,
        payload: &Map<String, Value>,
    ) -> Result<(), String> {
        let key = uid.to_string();
        let mut action: Option<String> = None;
        if let Some(v) = payload.get("action") {
            let a = v
                .as_str()
                .ok_or_else(|| "action must be allow|block".to_string())?;
            if a != "allow" && a != "block" {
                return Err("action must be allow|block".into());
            }
            action = Some(a.to_string());
        }
        let mut preset_change: Option<Option<String>> = None;
        if let Some(v) = payload.get("preset") {
            if v.is_null() {
                preset_change = Some(None);
            } else if let Some(s) = v.as_str() {
                let s = s.trim();
                if s.is_empty() || s == "none" || s == "default" {
                    preset_change = Some(None);
                } else if app_preset(s).is_some() {
                    preset_change = Some(Some(s.to_string()));
                } else {
                    return Err(format!("unknown privacy preset: {s}"));
                }
            } else {
                return Err("preset must be a string or null".into());
            }
        }
        let mut bypass_change: Option<AppBypass> = None;
        if let Some(v) = payload.get("bypass") {
            let obj = v
                .as_object()
                .ok_or_else(|| "bypass must be an object".to_string())?;
            let mut cur = self
                .cfg
                .snapshot()
                .firewall
                .app_bypass
                .get(&key)
                .copied()
                .unwrap_or_default();
            if let Some(all) = obj.get("all") {
                let b = all
                    .as_bool()
                    .ok_or_else(|| "bypass.all must be a boolean".to_string())?;
                cur.dns = b;
                cur.firewall = b;
                cur.proxy = b;
                cur.hijack = b;
            }
            for (name, slot) in [
                ("dns", &mut cur.dns),
                ("firewall", &mut cur.firewall),
                ("proxy", &mut cur.proxy),
                ("hijack", &mut cur.hijack),
            ] {
                if let Some(val) = obj.get(name) {
                    *slot = val
                        .as_bool()
                        .ok_or_else(|| format!("bypass.{name} must be a boolean"))?;
                }
            }
            for k in obj.keys() {
                if !matches!(k.as_str(), "dns" | "firewall" | "proxy" | "hijack" | "all") {
                    return Err(format!("unknown bypass layer: {k}"));
                }
            }
            bypass_change = Some(cur);
        }
        if action.is_none() && preset_change.is_none() && bypass_change.is_none() {
            return Err("expected action, preset and/or bypass".into());
        }
        self.cfg.update(|c| {
            if let Some(a) = &action {
                c.firewall.apps.insert(key.clone(), a.clone());
            }
            if let Some(p) = &preset_change {
                match p {
                    Some(preset) => {
                        c.firewall.app_presets.insert(key.clone(), preset.clone());
                    }
                    None => {
                        c.firewall.app_presets.remove(&key);
                    }
                }
            }
            if let Some(b) = bypass_change {
                if b.any() {
                    c.firewall.app_bypass.insert(key.clone(), b);
                } else {
                    c.firewall.app_bypass.remove(&key);
                }
            }
        })?;
        let _ = self.firewall.apply();
        Ok(())
    }

    pub fn clear_app_rule(&self, uid: u32) -> Result<(), String> {
        let key = uid.to_string();
        self.cfg.update(|c| {
            c.firewall.apps.remove(&key);
            c.firewall.app_presets.remove(&key);
            c.firewall.app_bypass.remove(&key);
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
        let mut refresh_custom_url: Option<String> = None;
        if CATEGORIES.iter().any(|c| c.id == item_id) {
            self.cfg.update(|c| {
                c.blocklists.categories.insert(item_id.to_string(), enabled);
            })?;
        } else {
            self.cfg.update(|c| {
                if let Some(entry) = c.blocklists.custom.iter_mut().find(|e| e.id == item_id) {
                    entry.enabled = enabled;
                    refresh_custom_url = Some(entry.url.clone());
                }
            })?;
        }
        self.blocklists.set_enabled(item_id, enabled);
        self.reconfigure_blocklists();
        // Enabling an empty list/list category should fetch it immediately in
        // the background so the UI count populates without a manual refresh.
        if enabled {
            if CATEGORIES.iter().any(|c| c.id == item_id) {
                if self.blocklists.category_count(item_id) == 0 {
                    let mgr = self.blocklists.clone();
                    let cid = item_id.to_string();
                    std::thread::spawn(move || {
                        let _ = mgr.refresh_category(&cid);
                    });
                }
            } else if let Some(url) = refresh_custom_url {
                if self.blocklists.custom_count(item_id) == 0 {
                    let mgr = self.blocklists.clone();
                    let cid = item_id.to_string();
                    std::thread::spawn(move || {
                        let _ = mgr.refresh_custom(&cid, &url);
                    });
                }
            }
        }
        Ok(())
    }

    pub fn add_custom_list(&self, url: &str, enabled: bool) -> Result<String, String> {
        let url = url.trim();
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return Err("url must be http(s)".into());
        }
        if url.len() > 2048 {
            return Err("url is too long".into());
        }
        // Adding the same presets/list twice reuses the saved entry instead of
        // creating duplicate custom lists.
        if let Some(existing) = self
            .cfg
            .snapshot()
            .blocklists
            .custom
            .iter()
            .find(|e| e.url == url)
            .cloned()
        {
            if existing.enabled != enabled {
                self.set_blocklist(&existing.id, enabled)?;
            }
            if self.blocklists.custom_count(&existing.id) == 0 {
                let _ = self.blocklists.refresh_custom(&existing.id, url);
            }
            self.reconfigure_blocklists();
            return Ok(existing.id);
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
        let out = refresh_lists(&self.cfg, &self.blocklists, false);
        self.reconfigure_blocklists();
        out
    }

    /// Trigger a full blocklist refresh in the background so the UI/API
    /// request returns immediately; polling `/api/blocklists` shows updates.
    pub fn start_blocklist_refresh(&self) -> Value {
        if self.dry_run {
            return json!({"ok": true, "started": false, "categories": 0, "domains": 0});
        }
        let cfg = self.cfg.clone();
        let mgr = self.blocklists.clone();
        std::thread::spawn(move || {
            let _ = refresh_lists(&cfg, &mgr, false);
        });
        json!({"ok": true, "started": true})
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
            "blocked_log": self.activity.blocked_log(conf.dns.log_size),
            "allow": conf.domains.allow,
            "block": conf.domains.block,
            "rewrites": conf.domains.rewrites
        })
    }

    // -- proxy -----------------------------------------------------------
    pub fn is_stopping(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    pub fn proxy_status(&self) -> Value {
        let conf = self.cfg.snapshot();
        let proxy = conf.proxy.clone();
        let stats = self.proxy.status();
        let endpoint = if proxy.enabled && !proxy.host.is_empty() && proxy.port != 0 {
            Some(format!("{}://{}:{}", proxy.kind, proxy.host, proxy.port))
        } else {
            None
        };
        // Snapshot the per-profile probe results together with the busy flag so
        // a poll can never observe partial results paired with `busy: false`.
        // The probe worker takes the same map lock before clearing `busy`.
        let (probed, probe_busy, probe_at) = {
            let map = self.profile_ips.lock().unwrap();
            (
                map.clone(),
                self.profile_probe_busy.load(Ordering::SeqCst),
                *self.profile_probe_at.lock().unwrap(),
            )
        };
        let profiles: Vec<Value> = proxy
            .profiles
            .iter()
            .enumerate()
            .map(|(index, p)| {
                let current = profile_matches_active(&proxy, p);
                let key = profile_key(p);
                let observed = probed.get(&key).cloned().unwrap_or(Value::Null);
                let observed_ip = observed
                    .get("ip")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                json!({
                    "index": index,
                    "key": key,
                    "name": p.name,
                    "type": p.kind,
                    "host": p.host,
                    "port": p.port,
                    "username": p.username,
                    "password_set": !p.password.is_empty(),
                    "wireguard": p.wireguard,
                    "wg_id": p.wg_id,
                    "country": p.country,
                    "active": current && proxy.enabled,
                    "selected": current,
                    "public_ip": observed_ip,
                    "ip_probe": observed,
                })
            })
            .collect();
        // Summarize distinct vs duplicate public IPs across all saved exits.
        let mut ip_groups: HashMap<String, Vec<String>> = HashMap::new();
        let mut checked = 0usize;
        let mut failed = 0usize;
        let mut unchecked = 0usize;
        for p in &proxy.profiles {
            let key = profile_key(p);
            match probed.get(&key) {
                Some(v)
                    if v.get("ok").and_then(|o| o.as_bool()).unwrap_or(false)
                        && !v.get("ip").and_then(|i| i.as_str()).unwrap_or("").is_empty() =>
                {
                    checked += 1;
                    let ip = v["ip"].as_str().unwrap_or("").to_string();
                    ip_groups.entry(ip).or_default().push(
                        if p.name.is_empty() { key.clone() } else { p.name.clone() },
                    );
                }
                Some(_) => failed += 1,
                None => unchecked += 1,
            }
        }
        let mut groups: Vec<Value> = ip_groups
            .iter()
            .filter(|(_, names)| names.len() > 1)
            .map(|(ip, names)| {
                let mut names = names.clone();
                names.sort();
                json!({"ip": ip, "count": names.len(), "profiles": names})
            })
            .collect();
        groups.sort_by(|a, b| {
            b["count"].as_u64().unwrap_or(0).cmp(&a["count"].as_u64().unwrap_or(0))
        });
        let duplicate_profiles: usize = ip_groups
            .values()
            .filter(|names| names.len() > 1)
            .map(|names| names.len())
            .sum();
        let unique_ips = ip_groups.len();
        let all_checked = checked + failed == proxy.profiles.len();
        let exit_ips = json!({
            "profiles": proxy.profiles.len(),
            "checked": checked,
            "failed": failed,
            "unchecked": unchecked,
            "all_checked": all_checked && !proxy.profiles.is_empty(),
            "unique": unique_ips,
            "duplicate_profiles": duplicate_profiles,
            "all_unique": all_checked && failed == 0 && !proxy.profiles.is_empty() && duplicate_profiles == 0,
            "duplicate_groups": groups,
        });
        let public_ip = self.public_ip.lock().unwrap().clone().unwrap_or_else(|| {
            let cached = proxy.rotation.last_ip.clone();
            let via = !cached.is_empty() && proxy.enabled;
            json!({
                "ip": cached,
                "via_proxy": via,
                "endpoint": if via {
                    format!("{}://{}:{}", proxy.kind, proxy.host, proxy.port)
                } else {
                    String::new()
                },
                "at": if via { proxy.rotation.last_at } else { 0 },
                "elapsed_ms": 0,
                "error": Value::Null,
                "cached": via
            })
        });
        let rot = &proxy.rotation;
        let interval = rot.interval_secs.max(1);
        let cooldown = rotation_cooldown_secs(proxy.profiles.len(), interval);
        let cycle_secs = cooldown.max(1) as u64;
        let now = now_secs();
        let mut history_out: Vec<Value> = recent_rotation_history(&rot.history, now, cooldown)
            .into_iter()
            .map(|r| {
                json!({
                    "ip": r.ip,
                    "profile": r.profile,
                    "profile_key": r.profile_key,
                    "at": r.at,
                    "cooldown_until": r.at + cooldown,
                    "seen": r.ip.is_empty() || r.at <= now,
                })
            })
            .collect();
        history_out.sort_by(|a, b| {
            b["at"].as_i64().unwrap_or(0).cmp(&a["at"].as_i64().unwrap_or(0))
        });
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
            "exempt_cidrs": proxy.exempt_cidrs,
            "exempt_uids": proxy.exempt_uids,
            "active": stats.get("active").cloned().unwrap_or(json!(0)),
            "relayed": stats.get("relayed").cloned().unwrap_or(json!(0)),
            "bypassed": stats.get("bypassed").cloned().unwrap_or(json!(0)),
            "last_error": stats.get("last_error").cloned().unwrap_or(Value::Null),
            "endpoint": endpoint,
            "listening_port": stats.get("port").cloned().unwrap_or(json!(0)),
            "profiles": profiles,
            "profile_count": proxy.profiles.len(),
            "profile_probe": {
                "busy": probe_busy,
                "last_at": probe_at,
            },
            "exit_ips": exit_ips,
            "last_test": self.last_proxy_test.lock().unwrap().clone(),
            "public_ip": public_ip,
            "rotation": {
                "enabled": rot.enabled,
                "interval_secs": interval,
                "interval_minutes": (interval + 59) / 60,
                "busy": self.rotation_busy.load(Ordering::SeqCst),
                "last_at": rot.last_at,
                "next_at": rot.next_at,
                "last_index": rot.last_index,
                "last_profile": rot.last_profile,
                "last_ip": rot.last_ip,
                "last_error": rot.last_error,
                "cooldown_secs": cooldown,
                "cycle_secs": cycle_secs,
                "cycle_minutes": (cycle_secs + 59) / 60,
                "history_count": history_out.len(),
                "history": history_out,
            },
            "wireguard": {
                "helper": wireguard::helper_binary().map(|p| p.display().to_string()),
                "available": self.wireguard.available(),
                "running": self.wireguard.running_ids(),
                "dir": self.wg_dir.display().to_string(),
            }
        })
    }

    /// Probe the current public IP (directly or through the active proxy) and
    /// cache it for the Proxy page and rotation status.
    pub fn check_public_ip(&self, payload: &Map<String, Value>) -> Value {
        let conf = self.cfg.snapshot();
        let force_direct = payload.get("direct").and_then(|v| v.as_bool()).unwrap_or(false)
            || payload
                .get("via_proxy")
                .and_then(|v| v.as_bool())
                .map(|v| !v)
                .unwrap_or(false);
        let via_proxy = !force_direct
            && conf.proxy.enabled
            && !conf.proxy.host.is_empty()
            && conf.proxy.port != 0;
        let endpoint = if via_proxy {
            format!("{}://{}:{}", conf.proxy.kind, conf.proxy.host, conf.proxy.port)
        } else {
            String::new()
        };
        let started = Instant::now();
        let result = if via_proxy {
            fetch_public_ip_via_proxy(
                &conf.proxy.kind,
                &conf.proxy.host,
                conf.proxy.port,
                &conf.proxy.username,
                &conf.proxy.password,
                Duration::from_secs(12),
            )
        } else {
            fetch_public_ip_direct(Duration::from_secs(8))
        };
        let elapsed_ms = started.elapsed().as_millis() as u64;
        let at = now_secs();
        let mut out = self.proxy_status();
        let obj = match result {
            Ok(ip) => {
                let obj = json!({
                    "ip": ip,
                    "via_proxy": via_proxy,
                    "endpoint": endpoint,
                    "at": at,
                    "elapsed_ms": elapsed_ms,
                    "error": Value::Null
                });
                *self.public_ip.lock().unwrap() = Some(obj.clone());
                if let Some(o) = out.as_object_mut() {
                    o.insert("ok".into(), json!(true));
                    o.insert(
                        "message".into(),
                        json!(format!(
                            "Public IP {} ({})",
                            ip,
                            if via_proxy {
                                format!("via {endpoint}")
                            } else {
                                "direct".to_string()
                            }
                        )),
                    );
                }
                obj
            }
            Err(err) => {
                let obj = json!({
                    "ip": "",
                    "via_proxy": via_proxy,
                    "endpoint": endpoint,
                    "at": at,
                    "elapsed_ms": elapsed_ms,
                    "error": err
                });
                *self.public_ip.lock().unwrap() = Some(obj.clone());
                if let Some(o) = out.as_object_mut() {
                    o.insert("ok".into(), json!(false));
                    o.insert("message".into(), json!(format!("Public IP check failed: {err}")));
                    o.insert("error".into(), json!(err));
                }
                obj
            }
        };
        if let Some(o) = out.as_object_mut() {
            o.insert("public_ip".into(), obj);
        }
        out
    }

    fn record_profile_ip(
        &self,
        profile: &ProxyProfile,
        result: &Result<String, String>,
        elapsed_ms: u64,
        at: i64,
    ) {
        let key = profile_key(profile);
        let mut map = self.profile_ips.lock().unwrap();
        let previous_ip = map
            .get(&key)
            .and_then(|v| v.get("ip"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let (ip, ok, error) = match result {
            Ok(ip) => (ip.clone(), true, Value::Null),
            Err(err) => (previous_ip, false, json!(err)),
        };
        map.insert(
            key,
            json!({
                "ip": ip,
                "ok": ok,
                "error": error,
                "at": at,
                "elapsed_ms": elapsed_ms,
                "name": profile.name,
                "endpoint": format!("{}://{}:{}", profile.kind, profile.host, profile.port),
            }),
        );
    }

    /// Probe every saved profile in the background and cache its public exit
    /// IP. Individual profiles are bounded and probed in small parallel batches
    /// so a large WARP pool stays responsive and dead exits cannot stall the
    /// API for long. Returns immediately; poll `GET /api/proxy` for results.
    pub fn refresh_profile_ips(self: &Arc<Self>) -> Value {
        if self
            .profile_probe_busy
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            let mut out = self.proxy_status();
            if let Some(o) = out.as_object_mut() {
                o.insert("ok".into(), json!(true));
                o.insert("started".into(), json!(false));
                o.insert("message".into(), json!("Exit IP probe is already running"));
            }
            return out;
        }
        let daemon = Arc::clone(self);
        let spawned = std::thread::Builder::new()
            .name("exit-ip-probe".into())
            .spawn(move || {
                let profiles = daemon.cfg.snapshot().proxy.profiles;
                for chunk in profiles.chunks(6) {
                    let results: Vec<(ProxyProfile, Result<String, String>, u64)> =
                        std::thread::scope(|scope| {
                            let handles: Vec<_> = chunk
                                .iter()
                                .cloned()
                                .map(|p| {
                                    let d = &*daemon;
                                    scope.spawn(move || {
                                        let started = Instant::now();
                                        // Never let a probe worker thread vanish
                                        // silently: a panicking worker is recorded
                                        // as a failed probe instead of being
                                        // dropped by `join().ok()` and leaving
                                        // profiles stuck as "unchecked".
                                        let result = std::panic::catch_unwind(
                                            std::panic::AssertUnwindSafe(|| {
                                                d.tor_bypass_guard(&p, false)?;
                                                d.ensure_wireguard_profile(&p)?;
                                                fetch_public_ip_via_proxy(
                                                    &p.kind,
                                                    &p.host,
                                                    p.port,
                                                    &p.username,
                                                    &p.password,
                                                    if is_loopback_proxy_host(&p.host) {
                                                        Duration::from_secs(12)
                                                    } else {
                                                        Duration::from_secs(8)
                                                    },
                                                )
                                            }),
                                        )
                                        .unwrap_or_else(|panic| {
                                            let msg = panic
                                                .downcast_ref::<&str>()
                                                .map(|s| (*s).to_string())
                                                .or_else(|| {
                                                    panic
                                                        .downcast_ref::<String>()
                                                        .cloned()
                                                })
                                                .unwrap_or_else(|| {
                                                    "unknown panic".to_string()
                                                });
                                            eprintln!(
                                                "exit IP probe for profile “{}” panicked: {msg}",
                                                p.name
                                            );
                                            Err(format!("probe worker panicked: {msg}"))
                                        });
                                        (p, result, started.elapsed().as_millis() as u64)
                                    })
                                })
                                .collect();
                            handles
                                .into_iter()
                                .filter_map(|h| h.join().ok())
                                .collect()
                        });
                    let at = now_secs();
                    for (p, result, elapsed_ms) in results {
                        daemon.record_profile_ip(&p, &result, elapsed_ms, at);
                    }
                }
                // Reap helpers that do not belong to the active profile.
                let conf = daemon.cfg.snapshot();
                let active_wg = conf
                    .proxy
                    .profiles
                    .iter()
                    .find(|p| p.wireguard && profile_matches_active(&conf.proxy, p))
                    .map(|p| p.wg_id.clone());
                if conf.proxy.enabled {
                    daemon.wireguard.stop_except(active_wg.as_deref());
                }
                // Publish completion under the results lock so `proxy_status`
                // snapshots results and `busy` atomically with respect to the
                // end of the probe.
                let done_at = now_secs();
                {
                    let _results_guard = daemon.profile_ips.lock().unwrap();
                    *daemon.profile_probe_at.lock().unwrap() = done_at;
                    daemon.profile_probe_busy.store(false, Ordering::SeqCst);
                }
            });
        if spawned.is_err() {
            self.profile_probe_busy.store(false, Ordering::SeqCst);
            let mut out = self.proxy_status();
            if let Some(o) = out.as_object_mut() {
                o.insert("ok".into(), json!(false));
                o.insert("started".into(), json!(false));
                o.insert("error".into(), json!("could not start exit IP probe"));
            }
            return out;
        }
        let mut out = self.proxy_status();
        if let Some(o) = out.as_object_mut() {
            o.insert("ok".into(), json!(true));
            o.insert("started".into(), json!(true));
            o.insert(
                "message".into(),
                json!(format!(
                    "Checking public IPs for {} saved profile(s)…",
                    self.cfg.snapshot().proxy.profiles.len()
                )),
            );
        }
        out
    }

    /// Update the automatic public-IP rotation schedule. Enabling rotation
    /// activates a saved profile, turns the transparent proxy on, and ensures
    /// protection is enabled so outbound TCP actually uses the selected exit.
    pub fn configure_rotation(&self, payload: &Map<String, Value>) -> Result<Value, String> {
        const MIN_SECS: u64 = 1;
        const MAX_SECS: u64 = 30 * 24 * 3600;
        let mut conf = self.cfg.snapshot();
        let mut interval_changed = false;
        if let Some(v) = payload.get("interval_secs") {
            let secs = parse_u64_value(v).ok_or_else(|| "interval_secs must be a number".to_string())?;
            if !(MIN_SECS..=MAX_SECS).contains(&secs) {
                return Err(format!("interval_secs must be {MIN_SECS}-{MAX_SECS}"));
            }
            conf.proxy.rotation.interval_secs = secs;
            interval_changed = true;
        }
        if let Some(v) = payload.get("interval_minutes") {
            let mins = parse_f64_value(v).ok_or_else(|| "interval_minutes must be a number".to_string())?;
            if !mins.is_finite() || mins <= 0.0 || mins * 60.0 > MAX_SECS as f64 {
                return Err("interval_minutes must be between 1 minute and 30 days".into());
            }
            let secs = ((mins * 60.0).round() as u64).max(MIN_SECS);
            conf.proxy.rotation.interval_secs = secs;
            interval_changed = true;
        }
        if let Some(v) = payload.get("enabled") {
            conf.proxy.rotation.enabled = v
                .as_bool()
                .ok_or_else(|| "enabled must be a boolean".to_string())?;
        }
        let now = now_secs();
        let interval = conf.proxy.rotation.interval_secs.max(1);
        let mut activation_changed = false;
        if conf.proxy.rotation.enabled {
            if conf.proxy.profiles.len() < 2 {
                return Err("add at least two saved proxy profiles before enabling auto-rotation".into());
            }
            let active_idx = conf
                .proxy
                .profiles
                .iter()
                .position(|p| profile_matches_active(&conf.proxy, p));
            match active_idx {
                Some(idx) => {
                    // Keep status accurate even before the first rotation.
                    if conf.proxy.rotation.last_index != idx as i64
                        || conf.proxy.rotation.last_profile != conf.proxy.profiles[idx].name
                    {
                        conf.proxy.rotation.last_index = idx as i64;
                        conf.proxy.rotation.last_profile = conf.proxy.profiles[idx].name.clone();
                    }
                }
                None => {
                    let p = conf.proxy.profiles[0].clone();
                    conf.proxy.kind = p.kind;
                    conf.proxy.host = p.host;
                    conf.proxy.port = p.port;
                    conf.proxy.username = p.username;
                    conf.proxy.password = p.password;
                    conf.proxy.rotation.last_index = 0;
                    conf.proxy.rotation.last_profile = p.name;
                    activation_changed = true;
                }
            }
            if !conf.proxy.enabled || !conf.protected {
                activation_changed = true;
            }
            conf.proxy.enabled = true;
            conf.protected = true;
            // An explicit enable/interval update starts a fresh countdown;
            // otherwise keep the existing schedule.
            if interval_changed || payload.contains_key("enabled") || conf.proxy.rotation.next_at == 0 {
                conf.proxy.rotation.next_at = now + interval as i64;
            }
            if interval_changed || payload.contains_key("enabled") {
                conf.proxy.rotation.last_error.clear();
            }
        } else {
            conf.proxy.rotation.next_at = 0;
        }
        if conf.proxy.rotation.enabled && !self.cfg.snapshot().proxy.enabled {
            let active_wg = conf
                .proxy
                .profiles
                .iter()
                .find(|p| p.wireguard && profile_matches_active(&conf.proxy, p))
                .cloned();
            if let Some(p) = active_wg {
                let was_running = self.wireguard.is_running(&p.wg_id);
                if let Err(err) = self.verify_wireguard_profile(&p) {
                    if !was_running {
                        self.wireguard.stop(&p.wg_id);
                    }
                    return Err(err);
                }
                self.wireguard.stop_except(Some(&p.wg_id));
            }
        }
        self.cfg.update(|c| *c = conf.clone())?;
        if activation_changed {
            self.apply_proxy()?;
        }
        let enabled = conf.proxy.rotation.enabled;
        let mut out = self.proxy_status();
        if let Some(o) = out.as_object_mut() {
            o.insert("ok".into(), json!(true));
            o.insert(
                "message".into(),
                json!(if enabled {
                    format!(
                        "Auto-rotate every {} across {} saved proxies",
                        fmt_interval(interval),
                        conf.proxy.profiles.len()
                    )
                } else {
                    "Auto-rotation disabled".to_string()
                }),
            );
        }
        Ok(out)
    }

    /// Release one or more public IP/profile records from the rotation
    /// cooldown history, optionally switching to the matching saved profile
    /// immediately. Lets the user explicitly reuse a public IP that is still
    /// inside the pool-reuse cooldown window.
    pub fn release_rotation_cooldown(
        &self,
        payload: &Map<String, Value>,
    ) -> Result<Value, String> {
        if self.rotation_busy.load(Ordering::SeqCst) {
            return Err("A proxy rotation is already in progress".into());
        }
        let ip = payload
            .get("ip")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        let profile_key_filter = payload
            .get("profile_key")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let profile_name_filter = payload
            .get("profile")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let all = payload
            .get("all")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let use_now = payload
            .get("use")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let explicit_index = payload
            .get("index")
            .and_then(|v| v.as_u64())
            .map(|v| v as usize);
        if !all
            && ip.is_empty()
            && profile_key_filter.is_none()
            && profile_name_filter.is_none()
            && explicit_index.is_none()
        {
            return Err(
                "expected {ip} and/or {profile_key|profile|index}, or {all:true}".into(),
            );
        }
        let conf = self.cfg.snapshot();
        let profiles = conf.proxy.profiles.clone();
        let index_key = if let Some(idx) = explicit_index {
            let profile = profiles
                .get(idx)
                .ok_or_else(|| "profile index out of range".to_string())?;
            Some(profile_key(profile))
        } else {
            None
        };
        let matches = |r: &RotationRecord| -> bool {
            if !ip.is_empty() && r.ip != ip {
                return false;
            }
            if let Some(pk) = profile_key_filter.as_deref() {
                if r.profile_key != pk {
                    return false;
                }
            }
            if let Some(name) = profile_name_filter.as_deref() {
                if r.profile != name && r.profile_key != name {
                    return false;
                }
            }
            if let Some(key) = index_key.as_deref() {
                if r.profile_key != key {
                    return false;
                }
            }
            true
        };
        let mut target_idx: Option<usize> = explicit_index;
        if target_idx.is_none() {
            if let Some(filter) = profile_key_filter
                .as_deref()
                .or(profile_name_filter.as_deref())
            {
                target_idx = profiles
                    .iter()
                    .position(|p| profile_key(p) == filter || p.name == filter);
            }
        }
        if target_idx.is_none() {
            if let Some(key) = conf
                .proxy
                .rotation
                .history
                .iter()
                .find(|r| matches(r) && !r.profile_key.is_empty())
                .map(|r| r.profile_key.clone())
            {
                target_idx = profiles.iter().position(|p| profile_key(p) == key);
            }
        }
        let mut released = 0usize;
        self.cfg.update(|c| {
            let before = c.proxy.rotation.history.len();
            if all {
                c.proxy.rotation.history.clear();
                c.proxy.rotation.last_error.clear();
            } else {
                c.proxy.rotation.history.retain(|r| !matches(r));
            }
            released = before.saturating_sub(c.proxy.rotation.history.len());
        })?;
        if use_now {
            let idx = target_idx.ok_or_else(|| {
                format!(
                    "released {released} cooldown record(s), but no saved proxy profile matches that IP/entry"
                )
            })?;
            let profile_name = profiles[idx].name.clone();
            if let Err(err) = self.use_proxy_profile(idx) {
                return Err(format!(
                    "released {released} cooldown record(s), but activating profile “{profile_name}” failed: {err}"
                ));
            }
            let empty = Map::new();
            let mut out = self.check_public_ip(&empty);
            if let Some(o) = out.as_object_mut() {
                o.insert("ok".into(), json!(true));
                o.insert("released".into(), json!(released));
                o.insert("used_index".into(), json!(idx));
                o.insert("used_profile".into(), json!(profile_name));
                let check_ok = o
                    .get("public_ip")
                    .and_then(|p| p.get("ip"))
                    .and_then(|v| v.as_str())
                    .map(|s| !s.is_empty())
                    .unwrap_or(false);
                let observed = o
                    .get("public_ip")
                    .and_then(|p| p.get("ip"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let msg = if check_ok {
                    format!(
                        "Released cooldown ({released} record(s)) and switched to {profile_name} · public IP {observed}"
                    )
                } else {
                    let err = o
                        .get("public_ip")
                        .and_then(|p| p.get("error"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown error");
                    format!(
                        "Released cooldown ({released} record(s)) and switched to {profile_name}, but the public-IP check failed: {err}"
                    )
                };
                o.insert("message".into(), json!(msg));
            }
            return Ok(out);
        }
        let mut out = self.proxy_status();
        if let Some(o) = out.as_object_mut() {
            o.insert("ok".into(), json!(true));
            o.insert("released".into(), json!(released));
            if let Some(idx) = target_idx {
                o.insert("profile_index".into(), json!(idx));
                o.insert("profile_name".into(), json!(profiles[idx].name));
            }
            let msg = if all {
                format!("Cleared all {released} rotation cooldown record(s)")
            } else if released > 0 {
                format!("Released {released} rotation cooldown record(s)")
            } else {
                "No matching rotation cooldown records were found".to_string()
            };
            o.insert("message".into(), json!(msg));
        }
        Ok(out)
    }

    /// Manually rotate to the next saved proxy profile, verifying the new exit
    /// public IP through the tunnel. Returns the proxy status plus rotation
    /// outcome fields (`ok`, `message`, `attempts`, previous/new IP).
    pub fn rotate_proxy_now(&self) -> Value {
        if self
            .rotation_busy
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            let mut out = self.proxy_status();
            if let Some(o) = out.as_object_mut() {
                o.insert("ok".into(), json!(false));
                o.insert("message".into(), json!("A proxy rotation is already in progress"));
                o.insert("error".into(), json!("rotation already in progress"));
                o.insert("attempts".into(), json!([]));
                o.insert("previous_ip".into(), Value::Null);
                o.insert("new_ip".into(), Value::Null);
                o.insert("changed".into(), json!(false));
                o.insert("profile".into(), Value::Null);
                o.insert("elapsed_ms".into(), json!(0));
            }
            return out;
        }
        let result = self.rotate_proxy_inner();
        self.rotation_busy.store(false, Ordering::SeqCst);
        result
    }

    fn rotate_proxy_inner(&self) -> Value {
        let started = Instant::now();
        let conf = self.cfg.snapshot();
        let profiles = conf.proxy.profiles.clone();
        let now = now_secs();
        let interval = conf.proxy.rotation.interval_secs.max(1);
        let cooldown = rotation_cooldown_secs(profiles.len(), interval);
        let schedule_next = |c: &mut rethink_core::config::ConfigData| {
            c.proxy.rotation.last_at = now;
            c.proxy.rotation.next_at = if c.proxy.rotation.enabled {
                now + interval as i64
            } else {
                0
            };
        };
        if profiles.len() < 2 {
            let msg = "add at least two saved proxy profiles to rotate the public IP".to_string();
            let _ = self.cfg.update(|c| {
                schedule_next(c);
                c.proxy.rotation.last_error = msg.clone();
            });
            let mut out = self.proxy_status();
            if let Some(o) = out.as_object_mut() {
                o.insert("ok".into(), json!(false));
                o.insert("message".into(), json!(format!("Public IP rotation failed: {msg}")));
                o.insert("error".into(), json!(msg));
                o.insert("attempts".into(), json!([]));
                o.insert("previous_ip".into(), Value::Null);
                o.insert("new_ip".into(), Value::Null);
                o.insert("changed".into(), json!(false));
                o.insert("profile".into(), Value::Null);
                o.insert("elapsed_ms".into(), json!(started.elapsed().as_millis() as u64));
            }
            return out;
        }
        let active_idx = profiles
            .iter()
            .position(|p| profile_matches_active(&conf.proxy, p));
        let anchor = active_idx.unwrap_or_else(|| {
            let last = conf.proxy.rotation.last_index;
            if last >= 0 && (last as usize) < profiles.len() {
                last as usize
            } else {
                profiles.len() - 1
            }
        });
        let anchor_profile = profiles.get(anchor).cloned();
        // Only exits used within the current pool-cycle cooldown are considered.
        let mut history = recent_rotation_history(&conf.proxy.rotation.history, now, cooldown);
        // Determine the IP currently used before we switch exits.
        let active_endpoint = format!("{}://{}:{}", conf.proxy.kind, conf.proxy.host, conf.proxy.port);
        let mut previous_ip: Option<String> = None;
        if let Some(cached) = self.public_ip.lock().unwrap().clone() {
            let ip = cached.get("ip").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let at = cached.get("at").and_then(|v| v.as_i64()).unwrap_or(0);
            let ep = cached.get("endpoint").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let via = cached.get("via_proxy").and_then(|v| v.as_bool()).unwrap_or(false);
            if !ip.is_empty() && at >= now - 600 {
                if conf.proxy.enabled && via && ep == active_endpoint {
                    previous_ip = Some(ip);
                } else if !conf.proxy.enabled && !via {
                    previous_ip = Some(ip);
                }
            }
        }
        let mut failed_endpoints: HashMap<String, String> = HashMap::new();
        if previous_ip.is_none() {
            if conf.proxy.enabled && !conf.proxy.host.is_empty() && conf.proxy.port != 0 {
                if let Some(anchor_p) = &anchor_profile {
                    if let Err(err) = self.tor_bypass_guard(anchor_p, true) {
                        failed_endpoints.insert(profile_endpoint_key(anchor_p), err);
                    }
                    if let Err(err) = self.ensure_wireguard_profile(anchor_p) {
                        eprintln!("wireguard: {err}");
                    }
                    // Use the active profile's recently observed public IP as
                    // the strict "must change" anchor before a live probe.
                    let key = profile_key(anchor_p);
                    if let Some(v) = self.profile_ips.lock().unwrap().get(&key).cloned() {
                        let ip = v.get("ip").and_then(|i| i.as_str()).unwrap_or("").to_string();
                        let at = v.get("at").and_then(|i| i.as_i64()).unwrap_or(0);
                        let ok = v.get("ok").and_then(|o| o.as_bool()).unwrap_or(false);
                        if ok && !ip.is_empty() && at >= now - 600 {
                            previous_ip = Some(ip);
                        }
                    }
                }
                if previous_ip.is_none() {
                    match fetch_public_ip_via_proxy(
                        &conf.proxy.kind,
                        &conf.proxy.host,
                        conf.proxy.port,
                        &conf.proxy.username,
                        &conf.proxy.password,
                        Duration::from_secs(10),
                    ) {
                        Ok(ip) => {
                            *self.public_ip.lock().unwrap() = Some(json!({
                                "ip": ip,
                                "via_proxy": true,
                                "endpoint": active_endpoint,
                                "at": now,
                                "elapsed_ms": started.elapsed().as_millis() as u64,
                                "error": Value::Null
                            }));
                            previous_ip = Some(ip);
                        }
                        Err(err) => {
                            if is_transport_proxy_error(&err) {
                                failed_endpoints.insert(
                                    endpoint_key_for(
                                        &conf.proxy.kind,
                                        &conf.proxy.host,
                                        conf.proxy.port,
                                    ),
                                    err,
                                );
                            }
                            if !conf.proxy.rotation.last_ip.is_empty() {
                                previous_ip = Some(conf.proxy.rotation.last_ip.clone());
                            }
                        }
                    }
                }
            } else if !conf.proxy.rotation.last_ip.is_empty() {
                previous_ip = Some(conf.proxy.rotation.last_ip.clone());
            }
        }
        // Exclude the exit we are currently on (it stays on cooldown).
        let candidate_count = profiles.len().saturating_sub(1).min(32);
        // Bound the whole rotation so the CLI/UI request and the daemon
        // maintenance loop never stall for too long on dead proxies.
        let rotation_deadline = started + Duration::from_secs(40);
        let mut attempts: Vec<Value> = Vec::new();
        let mut chosen: Option<(usize, ProxyProfile, String)> = None;
        let mut last_err = String::new();
        for step in 1..=candidate_count {
            if self.is_stopping() {
                last_err = "daemon is stopping".into();
                break;
            }
            let remaining = rotation_deadline.saturating_duration_since(Instant::now());
            if remaining < Duration::from_millis(500) {
                last_err = "rotation time budget exceeded".into();
                break;
            }
            let idx = (anchor + step) % profiles.len();
            if idx == anchor {
                continue;
            }
            let p = &profiles[idx];
            let endpoint = format!("{}://{}:{}", p.kind, p.host, p.port);
            let endpoint_key = profile_endpoint_key(p);
            if let Err(err) = self.tor_bypass_guard(p, true) {
                last_err = err.clone();
                failed_endpoints.insert(endpoint_key.clone(), err.clone());
                attempts.push(json!({
                    "index": idx,
                    "profile": p.name,
                    "endpoint": endpoint,
                    "ok": false,
                    "ip": Value::Null,
                    "same_ip": false,
                    "cooldown": false,
                    "elapsed_ms": 0,
                    "error": err
                }));
                continue;
            }
            // Profiles in the pool reuse cooldown are probed: on filtered Wi-Fi
            // a WARP tunnel's public IP can change at any time, so an old
            // profile may now expose a fresh exit. If it still returns a
            // cooldown IP/profile it is skipped — rotation is strict and never
            // falls back to reusing a previous public IP.
            // Many saved profiles can share one local/upstream endpoint (for
            // example 20 Tor credentials on 127.0.0.1:9050, or several WARP
            // slots behind one port). Once that endpoint fails at the transport
            // level in this rotation, retrying sibling profiles would burn the
            // whole time budget on a blocked network instead of trying the
            // next independent endpoint (such as a working WARP exit).
            if let Some(reason) = failed_endpoints.get(&endpoint_key) {
                let msg = format!(
                    "skipped {endpoint}: endpoint failed earlier in this rotation ({reason})"
                );
                attempts.push(json!({
                    "index": idx,
                    "profile": p.name,
                    "endpoint": endpoint,
                    "ok": false,
                    "skipped": true,
                    "endpoint_failed": true,
                    "ip": Value::Null,
                    "same_ip": false,
                    "cooldown": false,
                    "elapsed_ms": 0,
                    "error": msg
                }));
                last_err = msg;
                continue;
            }
            if let Err(err) = self.ensure_wireguard_profile(p) {
                attempts.push(json!({
                    "index": idx,
                    "profile": p.name,
                    "endpoint": endpoint,
                    "ok": false,
                    "ip": Value::Null,
                    "same_ip": false,
                    "cooldown": false,
                    "elapsed_ms": 0,
                    "error": err
                }));
                last_err = attempts
                    .last()
                    .and_then(|a| a["error"].as_str())
                    .unwrap_or("WireGuard helper failed")
                    .to_string();
                continue;
            }
            let probe_started = Instant::now();
            // Local loopback exits (e.g. Tor on 127.0.0.1:9050 via a WARP
            // outbound Socks5Proxy) may need several seconds to build a fresh
            // circuit/handshake; give them a longer per-candidate budget than
            // direct WARP exits so transient slow handshakes are not errors.
            let per_candidate = if is_loopback_proxy_host(&p.host) {
                Duration::from_secs(12)
            } else {
                Duration::from_secs(4)
            };
            let result = fetch_public_ip_via_proxy(
                &p.kind,
                &p.host,
                p.port,
                &p.username,
                &p.password,
                remaining.min(per_candidate),
            );
            let elapsed_ms = probe_started.elapsed().as_millis() as u64;
            self.record_profile_ip(p, &result, elapsed_ms, now);
            match result {
                Ok(ip) => {
                    let same = previous_ip.as_deref() == Some(ip.as_str());
                    if same {
                        let msg = format!("{endpoint} returned the same public IP {ip}");
                        attempts.push(json!({
                            "index": idx,
                            "profile": p.name,
                            "endpoint": endpoint,
                            "ok": true,
                            "ip": ip,
                            "same_ip": true,
                            "cooldown": false,
                            "elapsed_ms": elapsed_ms,
                            "error": msg
                        }));
                        last_err = msg;
                        continue;
                    }
                    let profile_key = profile_key(p);
                    let ip_until = ip_cooldown_until(&history, &ip, now, cooldown);
                    let profile_until = profile_cooldown_until(&history, &profile_key, now, cooldown);
                    if let Some(until) = ip_until.or(profile_until) {
                        let msg = format!(
                            "{} returned reachable public IP {} but the exit is in the pool reuse cooldown ({} remaining)",
                            if p.name.is_empty() { endpoint.clone() } else { p.name.clone() },
                            ip,
                            fmt_cooldown(until.saturating_sub(now))
                        );
                        attempts.push(json!({
                            "index": idx,
                            "profile": p.name,
                            "endpoint": endpoint,
                            "ok": true,
                            "ip": ip,
                            "same_ip": false,
                            "cooldown": true,
                            "cooldown_until": until,
                            "elapsed_ms": elapsed_ms,
                            "error": msg
                        }));
                        last_err = msg;
                        continue;
                    }
                    attempts.push(json!({
                        "index": idx,
                        "profile": p.name,
                        "endpoint": endpoint,
                        "ok": true,
                        "ip": ip,
                        "same_ip": false,
                        "cooldown": false,
                        "elapsed_ms": elapsed_ms,
                        "error": Value::Null
                    }));
                    chosen = Some((idx, p.clone(), ip));
                    break;
                }
                Err(err) => {
                    if is_transport_proxy_error(&err) {
                        failed_endpoints.insert(endpoint_key.clone(), err.clone());
                    }
                    attempts.push(json!({
                        "index": idx,
                        "profile": p.name,
                        "endpoint": endpoint,
                        "ok": false,
                        "ip": Value::Null,
                        "same_ip": false,
                        "cooldown": false,
                        "elapsed_ms": elapsed_ms,
                        "error": err
                    }));
                    last_err = attempts
                        .last()
                        .and_then(|a| a["error"].as_str())
                        .unwrap_or("proxy failed")
                        .to_string();
                }
            }
        }
        if let Some((idx, p, ip)) = chosen {
            let endpoint = format!("{}://{}:{}", p.kind, p.host, p.port);
            let changed = previous_ip.as_ref().map(|prev| prev != &ip).unwrap_or(true);
            // Record both the exit being left (with the IP it just used) and
            // the newly selected exit so neither is reused for a full pool cycle.
            if let Some(prev_p) = &anchor_profile {
                let prev_key = profile_key(prev_p);
                if profile_cooldown_until(&history, &prev_key, now, cooldown).is_none() {
                    history.push(RotationRecord {
                        ip: previous_ip.clone().unwrap_or_default(),
                        profile_key: prev_key,
                        profile: prev_p.name.clone(),
                        at: now,
                    });
                }
            }
            let chosen_key = profile_key(&p);
            // Strict rotation never selects an IP/profile that was in
            // cooldown, so replace any stale records for the chosen key/IP
            // before recording it.
            history.retain(|r| {
                r.profile_key != chosen_key && (ip.is_empty() || r.ip != ip)
            });
            history.push(RotationRecord {
                ip: ip.clone(),
                profile_key: chosen_key,
                profile: p.name.clone(),
                at: now,
            });
            history = recent_rotation_history(&history, now, cooldown);
            let update = self.cfg.update(|c| {
                c.proxy.kind = p.kind.clone();
                c.proxy.host = p.host.clone();
                c.proxy.port = p.port;
                c.proxy.username = p.username.clone();
                c.proxy.password = p.password.clone();
                c.proxy.enabled = true;
                c.protected = true;
                schedule_next(c);
                c.proxy.rotation.last_index = idx as i64;
                c.proxy.rotation.last_profile = p.name.clone();
                c.proxy.rotation.last_ip = ip.clone();
                c.proxy.rotation.last_error.clear();
                c.proxy.rotation.history = history.clone();
            });
            if let Err(err) = update {
                let mut out = self.proxy_status();
                if let Some(o) = out.as_object_mut() {
                    o.insert("ok".into(), json!(false));
                    o.insert("message".into(), json!(format!("Public IP rotation failed to save: {err}")));
                    o.insert("error".into(), json!(err));
                    o.insert("attempts".into(), json!(attempts));
                    o.insert("previous_ip".into(), json!(previous_ip));
                    o.insert("new_ip".into(), json!(ip));
                    o.insert("changed".into(), json!(false));
                    o.insert("profile".into(), Value::Null);
                    o.insert("elapsed_ms".into(), json!(started.elapsed().as_millis() as u64));
                }
                return out;
            }
            // Keep only the active helpers resident in memory.
            let keep_wg = if p.wireguard && !p.wg_id.is_empty() {
                Some(p.wg_id.as_str())
            } else {
                None
            };
            self.wireguard.stop_except(keep_wg);
            *self.public_ip.lock().unwrap() = Some(json!({
                "ip": ip,
                "via_proxy": true,
                "endpoint": endpoint,
                "at": now,
                "elapsed_ms": started.elapsed().as_millis() as u64,
                "error": Value::Null
            }));
            if let Err(err) = self.apply_proxy() {
                eprintln!("proxy: {err}");
            }
            // Drop still-open relayed TCP sessions so apps reconnect and the
            // remote service sees the new public IP instead of the old one.
            self.proxy.cut_active_connections();
            let mut out = self.proxy_status();
            if let Some(o) = out.as_object_mut() {
                o.insert("ok".into(), json!(true));
                o.insert(
                    "message".into(),
                    json!(format!(
                        "Rotated to {} · new public IP {}",
                        if p.name.is_empty() { endpoint.clone() } else { p.name.clone() },
                        ip
                    )),
                );
                o.insert("reused".into(), json!(false));
                o.insert("attempts".into(), json!(attempts));
                o.insert("previous_ip".into(), json!(previous_ip));
                o.insert("new_ip".into(), json!(ip));
                o.insert("changed".into(), json!(changed));
                o.insert("error".into(), Value::Null);
                o.insert(
                    "profile".into(),
                    json!({"index": idx, "name": p.name, "endpoint": endpoint}),
                );
                o.insert("elapsed_ms".into(), json!(started.elapsed().as_millis() as u64));
            }
            return out;
        }
        let same_count = attempts
            .iter()
            .filter(|a| a["ok"].as_bool().unwrap_or(false) && a["same_ip"].as_bool().unwrap_or(false))
            .count();
        let cooldown_count = attempts
            .iter()
            .filter(|a| {
                a["cooldown"].as_bool().unwrap_or(false)
                    || (a["skipped"].as_bool().unwrap_or(false)
                        && !a["endpoint_failed"].as_bool().unwrap_or(false))
            })
            .count();
        let fresh_blocked_count = same_count + cooldown_count;
        let msg = if !attempts.is_empty()
            && fresh_blocked_count > 0
            && fresh_blocked_count == attempts.len()
        {
            let mut parts: Vec<String> = Vec::new();
            if cooldown_count > 0 {
                parts.push(format!(
                    "{cooldown_count} exit(s) are in the pool reuse cooldown"
                ));
            }
            if same_count > 0 {
                parts.push(format!(
                    "{same_count} exit(s) returned the same public IP {}",
                    previous_ip.clone().unwrap_or_default()
                ));
            }
            format!(
                "no fresh public IP available ({}); add/connect an exit with a distinct public IP, or wait for the cooldown to expire — clear cooldowns only if you explicitly accept reusing an IP",
                parts.join("; ")
            )
        } else if !attempts.is_empty() && fresh_blocked_count > 0 {
            let mut parts: Vec<String> = Vec::new();
            if cooldown_count > 0 {
                parts.push(format!(
                    "{cooldown_count} exit(s) are in the pool reuse cooldown"
                ));
            }
            if same_count > 0 {
                parts.push(format!(
                    "{same_count} exit(s) returned the same public IP {}",
                    previous_ip.clone().unwrap_or_default()
                ));
            }
            let unavailable = attempts.len() - fresh_blocked_count;
            parts.push(format!("{unavailable} exit(s) were unreachable"));
            format!(
                "no fresh public IP available ({}); add/connect an exit with a distinct public IP, or wait for the cooldown to expire — clear cooldowns only if you explicitly accept reusing an IP",
                parts.join("; ")
            )
        } else if !attempts.is_empty() && same_count == attempts.len() {
            format!(
                "all reachable proxies returned the same public IP {}; add a distinct exit or reconnect one tunnel",
                previous_ip.clone().unwrap_or_default()
            )
        } else {
            format!(
                "no saved proxy profile provided a working fresh exit ({} tried); last error: {}",
                attempts.len(),
                if last_err.is_empty() { "unknown error".into() } else { last_err }
            )
        };
        let _ = self.cfg.update(|c| {
            schedule_next(c);
            c.proxy.rotation.last_error = msg.clone();
            c.proxy.rotation.history = recent_rotation_history(&c.proxy.rotation.history, now, cooldown);
        });
        let failed_conf = self.cfg.snapshot();
        let active_wg = failed_conf
            .proxy
            .profiles
            .iter()
            .find(|p| p.wireguard && profile_matches_active(&failed_conf.proxy, p))
            .map(|p| p.wg_id.clone());
        if failed_conf.proxy.enabled {
            self.wireguard.stop_except(active_wg.as_deref());
        } else {
            self.wireguard.stop_all();
        }
        let mut out = self.proxy_status();
        if let Some(o) = out.as_object_mut() {
            o.insert("ok".into(), json!(false));
            o.insert("message".into(), json!(format!("Public IP rotation failed: {msg}")));
            o.insert("error".into(), json!(msg));
            o.insert("attempts".into(), json!(attempts));
            o.insert("previous_ip".into(), json!(previous_ip));
            o.insert("new_ip".into(), Value::Null);
            o.insert("changed".into(), json!(false));
            o.insert("reused".into(), json!(false));
            o.insert("profile".into(), Value::Null);
            o.insert("elapsed_ms".into(), json!(started.elapsed().as_millis() as u64));
        }
        out
    }

    /// Called once per second by the daemon scheduler thread. Fires a rotation
    /// when auto-rotation is enabled and its deadline has elapsed.
    pub fn rotation_tick(&self, now: i64) {
        let rot = self.cfg.with(|c| c.proxy.rotation.clone());
        if !rot.enabled || rot.next_at == 0 || now < rot.next_at {
            return;
        }
        if self.rotation_busy.load(Ordering::SeqCst) {
            return;
        }
        let _ = self.rotate_proxy_now();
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
            self.apply_proxy()?;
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

    /// Import a WireGuard client `.conf` (Proton VPN, Mullvad, wg-quick, …)
    /// as a saved profile backed by the pinned `wireproxy` helper.
    ///
    /// The raw config is persisted privately (0600) under
    /// `<config dir>/wireguard/<id>.conf`; only its non-secret metadata is
    /// added to the JSON config / API profile list.
    /// Install/fetch the pinned wireproxy helper on demand from the app/API.
    pub fn install_wireguard_helper(&self) -> Result<Value, String> {
        let path = wireguard::ensure_helper_installed()?;
        let mut out = self.proxy_status();
        if let Some(obj) = out.as_object_mut() {
            obj.insert("ok".into(), json!(true));
            obj.insert(
                "message".into(),
                json!(format!("WireGuard helper ready at {}", path.display())),
            );
        }
        Ok(out)
    }

    pub fn import_wireguard(&self, payload: &Map<String, Value>) -> Result<Value, String> {
        let raw = ["text", "config", "conf", "wireguard"]
            .iter()
            .find_map(|k| payload.get(*k).and_then(|v| v.as_str()))
            .ok_or_else(|| "expected {text: \"<WireGuard .conf contents>\"}".to_string())?;
        let parsed = wireguard::parse_wireguard_conf(raw)?;
        let filename = payload
            .get("filename")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let explicit_name = payload
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let file_stem = filename.map(|f| {
            Path::new(f)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(f)
                .trim()
                .to_string()
        });
        let name = explicit_name
            .or(file_stem.as_deref())
            .unwrap_or("WireGuard")
            .chars()
            .take(64)
            .collect::<String>();
        let country_raw = payload
            .get("country")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let country = {
            let normalised = wireguard::normalise_country(country_raw);
            if !normalised.is_empty() {
                normalised
            } else {
                let hint = format!("{} {}", filename.unwrap_or(""), name);
                wireguard::infer_country(&hint)
            }
        };
        let activate = payload
            .get("activate")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let conf = self.cfg.snapshot();
        let base_id = payload
            .get("id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(slug_wg_id)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| slug_wg_id(&name));
        let id = unique_wg_id(&self.wg_dir, &conf.proxy.profiles, &base_id);
        let port = allocate_wg_port(&conf.proxy.profiles)?;
        let rendered = parsed.render_wireproxy_config(&format!("127.0.0.1:{port}"))?;
        wireguard::write_private_config(&self.wg_dir, &id, &rendered)?;
        let profile = ProxyProfile {
            name: name.clone(),
            kind: "socks5".into(),
            host: "127.0.0.1".into(),
            port,
            username: String::new(),
            password: String::new(),
            bypass_lan: true,
            bypass_domains: Vec::new(),
            wireguard: true,
            wg_id: id.clone(),
            country: country.clone(),
        };
        // Always save the imported profile first (inactive). Activation is a
        // separate, verified step so a WireGuard config blocked by the local
        // firewall can never replace a working exit or black-hole traffic.
        let mut saved_index = 0usize;
        let update = self.cfg.update(|c| {
            saved_index = c.proxy.profiles.len();
            c.proxy.profiles.push(profile.clone());
            if c.proxy.profiles.len() > 1000 {
                c.proxy.profiles.truncate(1000);
                saved_index = saved_index.min(999);
            }
        });
        if let Err(err) = update {
            let _ = fs_remove_wg_files(&self.wg_dir, &id);
            return Err(err);
        }
        let mut activated = false;
        let mut activation_error: Option<String> = None;
        let mut public_ip: Option<String> = None;
        if activate {
            match self.verify_wireguard_profile(&profile) {
                Ok(ip) => {
                    let update = self.cfg.update(|c| {
                        c.proxy.kind = profile.kind.clone();
                        c.proxy.host = profile.host.clone();
                        c.proxy.port = profile.port;
                        c.proxy.username = profile.username.clone();
                        c.proxy.password = profile.password.clone();
                        c.proxy.enabled = true;
                    });
                    match update {
                        Ok(()) => {
                            activated = true;
                            public_ip = Some(ip);
                            self.wireguard.stop_except(Some(&id));
                            if let Err(err) = self.apply_proxy() {
                                eprintln!("proxy: {err}");
                            }
                        }
                        Err(err) => {
                            self.wireguard.stop(&id);
                            activation_error = Some(format!("save active profile: {err}"));
                        }
                    }
                }
                Err(err) => {
                    self.wireguard.stop(&id);
                    activation_error = Some(err);
                }
            }
        }
        let summary = parsed.summary();
        let mut status = self.proxy_status();
        let total = status["profile_count"].as_u64().unwrap_or(0);
        let message = if let Some(err) = &activation_error {
            format!(
                "Imported WireGuard profile “{}” (saved inactive on 127.0.0.1:{}). Activation failed: {err}",
                name, port
            )
        } else if activated {
            format!(
                "Imported and activated WireGuard profile “{}”{} on 127.0.0.1:{} (public IP {})",
                name,
                if country.is_empty() { String::new() } else { format!(" ({country})") },
                port,
                public_ip.as_deref().unwrap_or("?")
            )
        } else {
            format!(
                "Imported WireGuard profile “{}”{} on 127.0.0.1:{} (inactive; use `rethinkctl proxy-use {}` or activate from the UI to test it)",
                name,
                if country.is_empty() { String::new() } else { format!(" ({country})") },
                port,
                saved_index
            )
        };
        if let Some(obj) = status.as_object_mut() {
            obj.insert("ok".into(), json!(activation_error.is_none()));
            obj.insert("imported".into(), json!(1));
            obj.insert("added".into(), json!(1));
            obj.insert("total".into(), json!(total));
            obj.insert("index".into(), json!(saved_index));
            obj.insert("activated".into(), json!(activated));
            obj.insert("activation_requested".into(), json!(activate));
            obj.insert("message".into(), json!(message));
            if let Some(err) = activation_error {
                obj.insert("error".into(), json!(err));
                obj.insert("warning".into(), json!(err));
            }
            if let Some(ip) = public_ip {
                obj.insert("public_ip".into(), json!({"ip": ip, "via_proxy": true}));
            }
            obj.insert(
                "profile".into(),
                json!({
                    "index": saved_index,
                    "name": name,
                    "type": "socks5",
                    "host": "127.0.0.1",
                    "port": port,
                    "wireguard": true,
                    "wg_id": id,
                    "country": country,
                    "endpoint": summary.endpoint,
                    "peers": summary.peers,
                    "has_ipv4": summary.has_ipv4,
                    "has_ipv6": summary.has_ipv6,
                    "has_dns": summary.has_dns,
                }),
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
        if profile.wireguard {
            let was_running = self.wireguard.is_running(&profile.wg_id);
            if let Err(err) = self.verify_wireguard_profile(&profile) {
                if !was_running {
                    self.wireguard.stop(&profile.wg_id);
                }
                return Err(err);
            }
        }
        self.cfg.update(|c| {
            c.proxy.kind = profile.kind.clone();
            c.proxy.host = profile.host.clone();
            c.proxy.port = profile.port;
            c.proxy.username = profile.username.clone();
            c.proxy.password = profile.password.clone();
            c.proxy.enabled = true;
        })?;
        let keep_wg = if profile.wireguard && !profile.wg_id.is_empty() {
            Some(profile.wg_id.as_str())
        } else {
            None
        };
        self.wireguard.stop_except(keep_wg);
        self.apply_proxy()?;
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

    /// Keep one WARP exit per unique public IP and replace removed WARP
    /// duplicates with additional Tor SOCKS profiles (credential-isolated).
    /// Profiles without a known public IP are probed first unless
    /// `probe_missing` is false.
    pub fn dedupe_warp_profiles(&self, payload: &Map<String, Value>) -> Result<Value, String> {
        let probe_missing = payload.get("probe_missing").and_then(|v| v.as_bool()).unwrap_or(true);
        let replace_with_tor = payload.get("replace_with_tor").and_then(|v| v.as_bool()).unwrap_or(true);
        let tor_host = payload
            .get("tor_host")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("127.0.0.1")
            .to_string();
        let tor_port = payload
            .get("tor_port")
            .and_then(|v| v.as_u64())
            .and_then(|n| u16::try_from(n).ok())
            .unwrap_or(9050);
        let conf = self.cfg.snapshot();
        let profiles = conf.proxy.profiles.clone();
        if profiles.is_empty() {
            return Ok(json!({"ok": true, "message": "no profiles", "removed": [], "added": []}));
        }

        let mut ips: HashMap<String, String> = HashMap::new();
        {
            let known = self.profile_ips.lock().unwrap_or_else(|e| e.into_inner());
            for (k, v) in known.iter() {
                if let Some(ip) = v.get("ip").and_then(|x| x.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
                    ips.insert(k.clone(), ip.to_string());
                }
            }
        }
        let is_warp = |p: &ProxyProfile| {
            let n = p.name.to_ascii_lowercase();
            !p.wireguard && (n.starts_with("warp") || n.contains("warp-"))
        };
        let mut probed: Vec<Value> = Vec::new();
        if probe_missing {
            let missing: Vec<ProxyProfile> = profiles
                .iter()
                .filter(|p| is_warp(p) && !ips.get(&profile_key(p)).map(|s| !s.is_empty()).unwrap_or(false))
                .cloned()
                .collect();
            for chunk in missing.chunks(6) {
                let started = now_secs();
                let results: Vec<(String, String, String, Result<String, String>)> =
                    std::thread::scope(|scope| {
                        let handles: Vec<_> = chunk
                            .iter()
                            .map(|p| {
                                let key = profile_key(p);
                                let name = p.name.clone();
                                let host = p.host.trim().to_string();
                                let port = p.port;
                                let kind = p.kind.trim().to_ascii_lowercase();
                                let endpoint = format!("{}://{}:{}", kind, host, port);
                                let username = p.username.clone();
                                let password = p.password.clone();
                                let timeout = if host == "127.0.0.1" || host == "localhost" { 12u64 } else { 8u64 };
                                scope.spawn(move || {
                                    let res = fetch_public_ip_via_proxy(
                                        &kind, &host, port, &username, &password, Duration::from_secs(timeout),
                                    );
                                    (key, name, endpoint, res)
                                })
                            })
                            .collect();
                        handles
                            .into_iter()
                            .filter_map(|h| h.join().ok())
                            .collect()
                    });
                for (key, name, endpoint, res) in results {
                    match res {
                        Ok(ip) => {
                            ips.insert(key.clone(), ip.clone());
                            let mut known = self.profile_ips.lock().unwrap_or_else(|e| e.into_inner());
                            known.insert(key.clone(), json!({"ip": ip, "ok": true, "error": Value::Null, "at": started, "name": name, "endpoint": endpoint}));
                            probed.push(json!({"profile": name, "ip": ip, "ok": true}));
                        }
                        Err(err) => {
                            let mut known = self.profile_ips.lock().unwrap_or_else(|e| e.into_inner());
                            known.insert(key.clone(), json!({"ip": "", "ok": false, "error": err.to_string(), "at": started, "name": name, "endpoint": endpoint}));
                            probed.push(json!({"profile": name, "error": err.to_string(), "ok": false}));
                        }
                    }
                }
            }
        }

        let active_conf = conf.proxy.clone();
        let mut keep: Vec<bool> = vec![true; profiles.len()];
        let mut seen_warp_ip: HashMap<String, usize> = HashMap::new();
        let mut removed: Vec<Value> = Vec::new();
        for (idx, p) in profiles.iter().enumerate() {
            if !is_warp(p) || p.wireguard { continue; }
            let key = profile_key(p);
            let ip = ips.get(&key).cloned().unwrap_or_default();
            if ip.is_empty() { continue; }
            if let Some(&first_idx) = seen_warp_ip.get(&ip) {
                let this_active = profile_matches_active(&active_conf, p);
                let first_active = profile_matches_active(&active_conf, &profiles[first_idx]);
                if this_active && !first_active {
                    keep[first_idx] = false;
                    removed.push(json!({"name": profiles[first_idx].name, "ip": ip, "reason": "duplicate_warp_ip"}));
                    seen_warp_ip.insert(ip.clone(), idx);
                } else {
                    keep[idx] = false;
                    removed.push(json!({"name": p.name, "ip": ip, "reason": "duplicate_warp_ip"}));
                }
            } else {
                seen_warp_ip.insert(ip, idx);
            }
        }

        let mut new_profiles: Vec<ProxyProfile> = Vec::new();
        for (idx, p) in profiles.into_iter().enumerate() {
            if keep[idx] { new_profiles.push(p); }
        }

        let mut added: Vec<Value> = Vec::new();
        if replace_with_tor && !removed.is_empty() {
            let mut used_names: std::collections::HashSet<String> = new_profiles.iter().map(|p| p.name.trim().to_ascii_lowercase()).collect();
            let mut existing_tor_ns: std::collections::HashSet<usize> = std::collections::HashSet::new();
            let parse_tor_n = |s: &str| -> Option<usize> {
                let s = s.trim().to_ascii_lowercase();
                let rest = s.strip_prefix("tor-").or_else(|| s.strip_prefix("tor"))?;
                let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                if digits.is_empty() { None } else { digits.parse().ok() }
            };
            for p in &new_profiles {
                if let Some(n) = parse_tor_n(&p.name) { existing_tor_ns.insert(n); }
                if let Some(n) = parse_tor_n(&p.username) { existing_tor_ns.insert(n); }
            }
            let mut next_n: usize = 1usize;
            let mut to_add = removed.len();
            while to_add > 0 {
                while existing_tor_ns.contains(&next_n) || used_names.contains(&format!("tor-{next_n:02}")) || used_names.contains(&format!("tor-{next_n}")) { next_n += 1; }
                let name = format!("Tor-{:02}", next_n);
                let username = format!("tor{next_n}");
                let profile = ProxyProfile {
                    name: name.clone(), kind: "socks5".into(), host: tor_host.clone(), port: tor_port,
                    username: username.clone(), password: "isolate".into(), bypass_lan: true,
                    bypass_domains: Vec::new(), wireguard: false, wg_id: String::new(), country: String::new(),
                };
                used_names.insert(name.to_ascii_lowercase());
                existing_tor_ns.insert(next_n);
                added.push(json!({"name": name, "kind": "socks5", "host": tor_host, "port": tor_port, "username": username}));
                new_profiles.push(profile);
                next_n += 1;
                to_add -= 1;
            }
        }

        let active_still_present = new_profiles.iter().any(|p| profile_matches_active(&active_conf, p));
        let active_removed = conf.proxy.enabled && !active_still_present;
        let removed_count = removed.len();
        let added_count = added.len();
        self.cfg.update(|c| {
            c.proxy.profiles = new_profiles.clone();
            if active_removed { c.proxy.enabled = false; }
        })?;
        if active_removed { let _ = self.apply_proxy(); }
        let mut status = self.proxy_status();
        if let Some(obj) = status.as_object_mut() {
            obj.insert("ok".into(), json!(true));
            obj.insert("removed".into(), json!(removed));
            obj.insert("added".into(), json!(added));
            obj.insert("probed".into(), json!(probed));
            obj.insert("active_removed".into(), json!(active_removed));
            obj.insert("message".into(), json!(format!("removed {removed_count} duplicate WARP profile(s), added {added_count} Tor profile(s)")));
        }
        Ok(status)
    }

    pub fn remove_proxy_profile(&self, index: usize) -> Result<Value, String> {
        let conf = self.cfg.snapshot();
        let Some(target) = conf.proxy.profiles.get(index).cloned() else {
            return Err("profile index out of range".into());
        };
        let was_active = profile_matches_active(&conf.proxy, &target);
        let mut removed = false;
        self.cfg.update(|c| {
            if index < c.proxy.profiles.len() {
                c.proxy.profiles.remove(index);
                removed = true;
                if was_active {
                    c.proxy.enabled = false;
                }
            }
        })?;
        if !removed {
            return Err("profile index out of range".into());
        }
        if target.wireguard && !target.wg_id.is_empty() {
            self.wireguard.stop(&target.wg_id);
            let _ = fs_remove_wg_files(&self.wg_dir, &target.wg_id);
        }
        if was_active {
            self.apply_proxy()?;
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
            if profile.wireguard {
                self.ensure_wireguard_profile(profile)?;
            }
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
        if let Some(v) = payload.get("exempt_cidrs") {
            let items: Vec<String> = match v {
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
                _ => return Err("exempt_cidrs must be a list of CIDRs".into()),
            };
            let mut normalized = Vec::new();
            for cidr in items {
                let (_, net) = rethink_core::firewall::normalize_cidr(&cidr)
                    .ok_or_else(|| format!("invalid CIDR in exempt_cidrs: {cidr}"))?;
                if !normalized.contains(&net) {
                    normalized.push(net);
                }
            }
            proxy.exempt_cidrs = normalized;
        }
        if let Some(v) = payload.get("exempt_uids") {
            let raw: Vec<String> = match v {
                Value::Array(items) => items
                    .iter()
                    .map(|x| match x {
                        Value::Number(n) => n.to_string(),
                        Value::String(s) => s.trim().to_string(),
                        _ => String::new(),
                    })
                    .filter(|s| !s.is_empty())
                    .collect(),
                Value::String(s) => s
                    .split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect(),
                _ => return Err("exempt_uids must be a list of numeric UIDs".into()),
            };
            let mut uids = Vec::new();
            for raw in raw {
                let uid: u32 = raw
                    .parse()
                    .map_err(|_| format!("invalid UID in exempt_uids: {raw}"))?;
                if !uids.contains(&uid) {
                    uids.push(uid);
                }
            }
            proxy.exempt_uids = uids;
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
        self.apply_proxy()?;
        Ok(())
    }

    pub fn toggle_proxy(&self, enabled: bool) -> Result<(), String> {
        let conf = self.cfg.snapshot();
        if enabled && (conf.proxy.host.is_empty() || conf.proxy.port == 0) {
            return Err("set host and port first".into());
        }
        self.cfg.update(|c| c.proxy.enabled = enabled)?;
        self.apply_proxy()?;
        Ok(())
    }

    fn apply_proxy(&self) -> Result<(), String> {
        let conf = self.cfg.snapshot();
        let port = conf.proxy.listen_port();
        let mut proxy_error = None;
        if conf.proxy.enabled && port != 0 {
            if let Err(err) = self.proxy.start(port) {
                self.firewall.set_proxy_listener_ready(false);
                proxy_error = Some(format!(
                    "transparent proxy listener could not start: {err}. Check `proxy.local_port` (currently {port}); another process may be using that port."
                ));
            } else {
                self.firewall.set_proxy_listener_ready(true);
            }
        } else {
            self.proxy.stop();
            self.firewall.set_proxy_listener_ready(false);
        }
        let _ = self.firewall.apply();
        match proxy_error {
            Some(err) => Err(err),
            None => Ok(()),
        }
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
            } else if let Err(err) = self.start_dns() {
                let _ = self.firewall.apply();
                return Err(format!("DNS listener could not start: {err}"));
            }
        } else {
            self.stop_dns();
        }
        let proxy_res = self.apply_proxy();
        let _ = self.firewall.apply();
        proxy_res?;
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
                "block_quic": conf.firewall.block_quic,
                "ip_denylist": conf.firewall.ip_denylist,
                "dropped_packets": activity_dropped + fw_packets,
                "error": self.firewall.last_error(),
                "dry_run": self.dry_run,
                "available": Firewall::available()
            },
            "service": crate::install::service_status_value(),
            "proxy": {
                "enabled": conf.proxy.enabled,
                "type": if conf.proxy.enabled { Some(conf.proxy.kind.clone()) } else { None },
                "endpoint": proxy_endpoint,
                "active_conns": pstatus.get("active").cloned().unwrap_or(json!(0)),
                "relayed": pstatus.get("relayed").cloned().unwrap_or(json!(0)),
                "last_error": pstatus.get("last_error").cloned().unwrap_or(Value::Null)
            },
            "bypass": {
                "enabled": self.bypass_effective_active(&conf, self.dns.lock().unwrap().is_some()),
                "configured": conf.bypass.enabled,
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
    /// A bypass profile is only truly armed when its saved flag is on, its
    /// selected resolver is the active DNS upstream, protection + the DNS
    /// module are enabled, and the DNS listener is actually running. This keeps
    /// the UI/API from reporting "BYPASS ARMED" for a stale flag after toggling
    /// protection/DNS off, changing the upstream, or a failed activation.
    fn bypass_effective_active(&self, conf: &ConfigData, dns_running: bool) -> bool {
        if !conf.bypass.enabled || !conf.protected || !conf.dns.enabled || !dns_running {
            return false;
        }
        let selected = conf.bypass.last_selected.trim();
        if selected.is_empty() {
            return false;
        }
        let current = format!(
            "{}:{}",
            conf.dns.upstream.kind.trim(),
            conf.dns.upstream.url.trim()
        );
        if selected != current {
            return false;
        }
        // If this daemon session actually ran a probe and found no working
        // endpoint, do not report the profile as armed even though the saved
        // flag/upstream still match: that is exactly the "armed but 0/N
        // reachable resolvers" misleading state. A restart with no probe yet
        // is reported with a separate unverified flag in bypass_status().
        if let Some((probes, selected, _, _)) = self.bypass.last_report() {
            if !probes.is_empty() && selected.is_none() {
                return false;
            }
        }
        true
    }

    /// Tor loopback proxies only work while the Unrestricted Network profile is
    /// effectively active on filtered networks. Rotation may auto-activate it
    /// before probing/changing the public IP through Tor; background per-profile
    /// probes report a clear warning instead so they never silently reconfigure
    /// the system just by opening the Proxy page.
    fn tor_bypass_guard(&self, profile: &ProxyProfile, auto_activate: bool) -> Result<(), String> {
        if !is_tor_profile(profile) {
            return Ok(());
        }
        let conf = self.cfg.snapshot();
        let running = self.dns.lock().unwrap().is_some();
        if self.bypass_effective_active(&conf, running) {
            return Ok(());
        }
        if !auto_activate {
            return Err(
                "Tor exit needs Unrestricted Network active (encrypted DNS + port-53 hijack); turn it on before probing or rotating through Tor".into(),
            );
        }
        match self.bypass_activate() {
            Ok(_) => {
                let conf = self.cfg.snapshot();
                let running = self.dns.lock().unwrap().is_some();
                if self.bypass_effective_active(&conf, running) {
                    Ok(())
                } else {
                    Err("Tor exit needs Unrestricted Network active, but automatic activation did not become effective".into())
                }
            }
            Err(err) => Err(format!(
                "Tor exit needs Unrestricted Network active; automatic bypass activation failed: {err}"
            )),
        }
    }

    fn apply_selected(&self, selected: &ProbeResult) -> Result<(), String> {
        let kind = selected.kind.as_str();
        let url = selected.url.as_str();
        let prev = self.cfg.snapshot();
        // Capture the pre-bypass DNS/protection state once so turning bypass
        // off restores it instead of leaving bypass DNS active.
        let rollback = prev.bypass.rollback.clone().unwrap_or_else(|| BypassRollback {
            dns_enabled: prev.dns.enabled,
            dns_upstream: prev.dns.upstream.clone(),
            dns_hijack: prev.dns.hijack,
            protected: prev.protected,
        });
        // plain candidates are bare IPs, which the plain upstream accepts
        self.upstream.configure(kind, url)?;
        let now = now_secs();
        if let Err(err) = self.cfg.update(|c| {
            c.dns.upstream.kind = kind.trim().to_ascii_lowercase();
            c.dns.upstream.url = url.trim().to_string();
            c.bypass.rollback = Some(rollback);
            c.bypass.last_selected = format!("{}:{}", kind, url);
            c.bypass.last_probe_at = now;
            c.bypass.enabled = true;
            c.dns.enabled = true;
            c.dns.hijack = true;
            c.protected = true;
            // Unrestricted Network only provides encrypted DNS + port-53 hijack.
            // It must NOT re-enable the transparent proxy or timed rotation:
            // that would suddenly route all system traffic through a saved
            // proxy/Tor exit and break normal internet access. Proxy and
            // rotation are independent, opt-in features.
            c.bypass.paused_rotation = false;
        }) {
            self.configure_upstream_from_cfg();
            return Err(err);
        }
        // Make sure the DNS server is running with the new upstream. If this
        // fails, roll the config/runtime back instead of leaving a stuck
        // "armed" flag on a bypass that never started.
        let running = self.dns.lock().unwrap().is_some();
        if running {
            self.stop_dns();
        }
        let dns_res = self.start_dns();
        let proxy_res = self.apply_proxy();
        let _ = self.firewall.apply();
        let mut apply_res = match (dns_res, proxy_res) {
            (Err(err), _) => Err(err),
            (Ok(()), Err(err)) => Err(err),
            (Ok(()), Ok(())) => Ok(()),
        };
        // Verify the new encrypted resolver actually answers a real query
        // before declaring Bypass active; otherwise roll back to keep DNS and
        // internet access working instead of blackholing every lookup.
        if apply_res.is_ok() {
            let q = rethink_core::dns::wire::build_query(0x4a21, "example.com", 1);
            match self.upstream.resolve(&q) {
                Ok(reply) if reply.len() >= 12 => {}
                Ok(_) => apply_res = Err("encrypted DNS resolver returned an empty test reply".into()),
                Err(err) => {
                    apply_res = Err(format!("encrypted DNS resolver failed test query: {err}"))
                }
            }
        }
        if let Err(err) = apply_res {
            let _ = self.cfg.update(|c| *c = prev.clone());
            self.configure_upstream_from_cfg();
            if prev.dns.enabled {
                let running = self.dns.lock().unwrap().is_some();
                if running {
                    self.stop_dns();
                }
                if let Err(restore_err) = self.start_dns() {
                    eprintln!("bypass rollback: DNS restart failed: {restore_err}");
                }
            } else {
                self.stop_dns();
            }
            let _ = self.apply_proxy();
            let _ = self.firewall.apply();
            return Err(err);
        }
        Ok(())
    }

    pub fn bypass_status(&self) -> Value {
        let conf = self.cfg.snapshot();
        let dns_running = self.dns.lock().unwrap().is_some();
        let active = self.bypass_effective_active(&conf, dns_running);
        let hijack_active = conf.dns.hijack && conf.protected && conf.firewall.enabled;
        let probed_this_session = self
            .bypass
            .last_report()
            .map(|(probes, _, _, _)| !probes.is_empty())
            .unwrap_or(false);
        let mut value = self.bypass.status(&conf.bypass);
        if let Some(obj) = value.as_object_mut() {
            obj.insert("active".into(), json!(active));
            obj.insert("configured".into(), json!(conf.bypass.enabled));
            obj.insert("probed_this_session".into(), json!(probed_this_session));
            obj.insert("dns_listening".into(), json!(dns_running));
            obj.insert("hijack_active".into(), json!(hijack_active));
            obj.insert("dns_upstream".into(), json!(conf.dns.upstream));
            obj.insert("dns_hijack".into(), json!(conf.dns.hijack));
            obj.insert("protected".into(), json!(conf.protected));
            obj.insert("proxy_enabled".into(), json!(conf.proxy.enabled));
            obj.insert("rotation_enabled".into(), json!(conf.proxy.rotation.enabled));
            obj.insert("paused_rotation".into(), json!(conf.bypass.paused_rotation));
            obj.insert("has_rollback".into(), json!(conf.bypass.rollback.is_some()));
        }
        value
    }

    pub fn bypass_update(&self, payload: &Map<String, Value>) -> Result<Value, String> {
        let original_bypass = self.cfg.snapshot().bypass;
        let mut bypass = original_bypass.clone();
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
        let mut enable_requested = false;
        let mut disable_requested = false;
        if let Some(v) = payload.get("enabled") {
            let enabled = v
                .as_bool()
                .ok_or_else(|| "enabled must be a boolean".to_string())?;
            if enabled {
                enable_requested = true;
            } else {
                disable_requested = true;
            }
        }
        if enable_requested {
            // Persist any resolver preference changes, but keep the old
            // enabled/rollback state until activation actually succeeds so a
            // failed probe/apply cannot leave a half-changed bypass profile.
            self.cfg.update(|c| c.bypass = bypass)?;
            // Follow the same probe/apply path as the Activate button so the
            // profile cannot be "armed" without active encrypted DNS + hijack.
            return match self.bypass_activate() {
                Ok(value) => Ok(value),
                Err(err) => {
                    let _ = self.cfg.update(|c| c.bypass = original_bypass);
                    Err(err)
                }
            };
        }
        self.cfg.update(|c| c.bypass = bypass)?;
        if disable_requested {
            // Switching bypass off must actually stop bypass DNS and the
            // bypass transport (proxy + rotation + helper tunnels), not just
            // flip the flag.
            return self.bypass_disable();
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
        self.bypass_disable_inner(None)
    }

    /// Shared bypass teardown. `force_protected` overrides the restored
    /// rollback's `protected` value (used by `set_protected(false)` /
    /// firewall-only mode so disabling protection/disarming bypass stays off).
    fn bypass_disable_inner(&self, force_protected: Option<bool>) -> Result<Value, String> {
        let before = self.cfg.snapshot();
        let was_active = before.bypass.enabled;
        let rollback = before.bypass.rollback.clone();
        let paused_rotation = before.proxy.rotation.enabled;
        self.cfg.update(|c| {
            c.bypass.enabled = false;
            c.bypass.paused_rotation = paused_rotation;
            c.bypass.rollback = None;
            // Bypass transport: never leave the transparent proxy or the
            // timed rotation running while bypass is off.
            c.proxy.rotation.enabled = false;
            c.proxy.rotation.next_at = 0;
            c.proxy.enabled = false;
            if let Some(rb) = rollback {
                c.dns.enabled = rb.dns_enabled;
                c.dns.upstream = rb.dns_upstream;
                c.dns.hijack = rb.dns_hijack;
                c.protected = rb.protected;
            } else if was_active {
                // Legacy configs without a captured snapshot: fall back to
                // the plain system resolver so bypass encrypted DNS stops.
                c.dns.upstream.kind = "system".into();
                c.dns.upstream.url.clear();
            }
            if let Some(force) = force_protected {
                c.protected = force;
            }
        })?;
        self.configure_upstream_from_cfg();
        let conf = self.cfg.snapshot();
        let mut dns_error = None;
        if conf.dns.enabled {
            let running = self.dns.lock().unwrap().is_some();
            if running {
                self.stop_dns();
            }
            if let Err(err) = self.start_dns() {
                dns_error = Some(err);
            }
        } else {
            self.stop_dns();
        }
        self.wireguard.stop_all();
        let proxy_res = self.apply_proxy();
        let _ = self.firewall.apply();
        if let Some(err) = dns_error {
            return Err(format!("DNS listener could not start: {err}"));
        }
        proxy_res?;
        *self.public_ip.lock().unwrap() = None;
        let mut out = self.bypass_status();
        if let Some(obj) = out.as_object_mut() {
            obj.insert("ok".into(), json!(true));
            obj.insert(
                "message".into(),
                json!(if paused_rotation {
                    "Bypass disabled · bypass DNS restored, proxy and rotation stopped (rotation stays off until re-enabled)"
                } else {
                    "Bypass disabled · bypass DNS restored, proxy and rotation stopped"
                }),
            );
        }
        Ok(out)
    }

    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn slug_wg_id(raw: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= 32 {
            break;
        }
    }
    let out = out.trim_matches('-').to_string();
    if out.is_empty() { "wg".into() } else { out }
}

fn unique_wg_id(dir: &Path, profiles: &[ProxyProfile], base: &str) -> String {
    let base = if base.is_empty() { "wg" } else { base };
    for n in 1..=1000 {
        let candidate = if n == 1 {
            base.to_string()
        } else {
            format!("{base}-{n}")
        };
        let used = profiles
            .iter()
            .any(|p| p.wireguard && p.wg_id == candidate);
        if !used && !dir.join(format!("{candidate}.conf")).exists() {
            return candidate;
        }
    }
    format!("{base}-{}", now_secs())
}

fn allocate_wg_port(profiles: &[ProxyProfile]) -> Result<u16, String> {
    for port in 18100u16..=18999 {
        if profiles
            .iter()
            .any(|p| p.port == port && (p.host == "127.0.0.1" || p.host == "localhost"))
        {
            continue;
        }
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return Ok(port);
        }
    }
    Err("no free loopback port in 18100-18999 for the WireGuard helper".into())
}

fn fs_remove_wg_files(dir: &Path, id: &str) -> std::io::Result<()> {
    let conf = wireguard::config_path(dir, id).map_err(std::io::Error::other)?;
    let _ = std::fs::remove_file(&conf);
    let _ = std::fs::remove_file(conf.with_extension("log"));
    Ok(())
}

fn endpoint_key_for(kind: &str, host: &str, port: u16) -> String {
    format!(
        "{}://{}:{}",
        kind.to_ascii_lowercase(),
        host.to_ascii_lowercase(),
        port
    )
}

/// True for saved local Tor SOCKS5 exits. Such exits need the Unrestricted Network
/// transport (encrypted DNS + hijack/proxy lifecycle) so Tor can reach relays
/// on filtered Wi-Fi; without it Tor only returns transport timeouts.
fn is_tor_profile(profile: &ProxyProfile) -> bool {
    if !is_loopback_proxy_host(&profile.host) {
        return false;
    }
    let name = profile.name.to_ascii_lowercase();
    let user = profile.username.to_ascii_lowercase();
    profile.port == 9050
        || profile.port == 9150
        || name.starts_with("tor")
        || name.contains("tor-")
        || user.starts_with("tor")
}

/// True when a proxy endpoint is on the local loopback interface (for example
/// the system Tor SOCKS listener). Such profiles need a longer handshake
/// timeout because Tor circuits can be slower to establish than WARP slots.
fn is_loopback_proxy_host(host: &str) -> bool {
    let h = host.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
    h == "localhost" || h == "::1" || h.starts_with("127.")
}

fn profile_endpoint_key(profile: &ProxyProfile) -> String {
    endpoint_key_for(&profile.kind, &profile.host, profile.port)
}

fn profile_key(profile: &ProxyProfile) -> String {
    if profile.wireguard && !profile.wg_id.is_empty() {
        format!("wg:{}", profile.wg_id)
    } else {
        format!(
            "{}://{}:{}|{}",
            profile.kind, profile.host, profile.port, profile.name
        )
    }
}

fn refresh_lists(
    cfg: &ConfigStore,
    mgr: &BlocklistManager,
    only_missing: bool,
) -> Value {
    let conf = cfg.snapshot();
    let cats: Vec<&'static str> = CATEGORIES
        .iter()
        .filter(|c| !only_missing || mgr.category_count(c.id) == 0)
        .map(|c| c.id)
        .collect();
    let customs: Vec<(String, String)> = conf
        .blocklists
        .custom
        .iter()
        .filter(|e| !only_missing || mgr.custom_count(&e.id) == 0)
        .map(|e| (e.id.clone(), e.url.clone()))
        .collect();
    let (categories, domains, custom_count) = std::thread::scope(|scope| {
        let handles: Vec<_> = cats
            .iter()
            .map(|id| {
                let id = *id;
                scope.spawn(move || (id, mgr.refresh_category(id)))
            })
            .collect();
        let mut custom_results = Vec::with_capacity(customs.len());
        for (id, url) in &customs {
            let result = mgr.refresh_custom(id, url);
            custom_results.push(result);
        }
        let mut categories = 0usize;
        let mut domains = 0usize;
        for handle in handles {
            if let Ok((_id, Ok(result))) = handle.join() {
                categories += 1;
                domains += result.get("count").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            }
        }
        for result in custom_results {
            domains += result.get("count").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        }
        (categories, domains, customs.len())
    });
    json!({
        "ok": true,
        "categories": categories,
        "custom": custom_count,
        "domains": domains
    })
}

fn recent_rotation_history(
    history: &[RotationRecord],
    now: i64,
    cooldown: i64,
) -> Vec<RotationRecord> {
    let mut out: Vec<RotationRecord> = history
        .iter()
        .filter(|r| r.at > 0 && r.at <= now + 300 && r.at >= now - cooldown)
        .cloned()
        .collect();
    if out.len() > 512 {
        let skip = out.len() - 512;
        out.drain(0..skip);
    }
    out
}

fn profile_cooldown_until(
    history: &[RotationRecord],
    key: &str,
    now: i64,
    cooldown: i64,
) -> Option<i64> {
    if key.is_empty() {
        return None;
    }
    history
        .iter()
        .filter(|r| r.profile_key == key)
        .map(|r| (r.at + cooldown).min(now + cooldown))
        .filter(|until| *until > now)
        .max()
}

fn ip_cooldown_until(
    history: &[RotationRecord],
    ip: &str,
    now: i64,
    cooldown: i64,
) -> Option<i64> {
    if ip.is_empty() {
        return None;
    }
    history
        .iter()
        .filter(|r| r.ip == ip)
        .map(|r| (r.at + cooldown).min(now + cooldown))
        .filter(|until| *until > now)
        .max()
}

fn fmt_cooldown(secs: i64) -> String {
    let secs = secs.max(0);
    if secs >= 3600 {
        format!("{}h {}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

fn profile_matches_active(
    proxy: &rethink_core::config::ProxyConfig,
    profile: &ProxyProfile,
) -> bool {
    proxy.kind.eq_ignore_ascii_case(&profile.kind)
        && proxy.host.eq_ignore_ascii_case(&profile.host)
        && proxy.port == profile.port
        && proxy.username == profile.username
}

fn parse_string_list(value: &Value, field: &str) -> Result<Vec<String>, String> {
    match value {
        Value::Array(items) => items
            .iter()
            .map(|v| {
                v.as_str()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| format!("{field} must be an array of non-empty strings"))
            })
            .collect(),
        Value::String(text) => Ok(text
            .split(|c| c == ',' || c == '\n' || c == '\r')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()),
        _ => Err(format!("{field} must be a string or array of strings")),
    }
}

fn firewall_rule_json(
    rule: &rethink_core::config::FirewallRule,
    rule_stats: &Value,
    rule_counters: &HashMap<String, (u64, u64)>,
) -> Value {
    let mut value = serde_json::to_value(rule).unwrap_or_else(|_| json!({}));
    if let Some(obj) = value.as_object_mut() {
        let stat = rule_stats.get(&rule.id);
        let blocked = stat.and_then(|s| s["blocked"].as_u64()).unwrap_or(0);
        let events = stat
            .and_then(|s| s["events"].as_array())
            .cloned()
            .unwrap_or_default();
        let (packets, bytes) = rule_counters.get(&rule.id).copied().unwrap_or((0, 0));
        obj.insert("blocked".into(), json!(blocked));
        obj.insert("blocked_queries".into(), json!(events.iter().filter(|e| e["kind"] == "dns").count()));
        obj.insert("recent_blocked".into(), json!(events));
        obj.insert("packets".into(), json!(packets));
        obj.insert("bytes".into(), json!(bytes));
    }
    value
}

fn parse_u32_list(value: &Value, field: &str) -> Result<Vec<u32>, String> {
    let parse_one = |v: &Value| -> Result<u32, String> {
        match v {
            Value::Number(n) => n
                .as_u64()
                .and_then(|x| u32::try_from(x).ok())
                .ok_or_else(|| format!("{field} entries must be non-negative integers")),
            Value::String(s) => s
                .trim()
                .parse::<u32>()
                .map_err(|_| format!("invalid {field} entry: {s}")),
            _ => Err(format!("{field} entries must be integers")),
        }
    };
    match value {
        Value::Array(items) => items.iter().map(parse_one).collect(),
        Value::String(text) => {
            let mut out = Vec::new();
            for part in text.split(|c: char| c == ',' || c.is_whitespace()) {
                let part = part.trim();
                if part.is_empty() {
                    continue;
                }
                out.push(
                    part.parse::<u32>()
                        .map_err(|_| format!("invalid {field} entry: {part}"))?,
                );
            }
            Ok(out)
        }
        Value::Number(_) => Ok(vec![parse_one(value)?]),
        _ => Err(format!("{field} must be an array or comma-separated string")),
    }
}

fn parse_u16_list(value: &Value, field: &str) -> Result<Vec<u16>, String> {
    let parse_one = |v: &Value| -> Result<u16, String> {
        let n = match v {
            Value::Number(n) => n.as_u64(),
            Value::String(s) => s.trim().parse::<u64>().ok(),
            _ => None,
        };
        match n {
            Some(x) if (1..=65535).contains(&x) => Ok(x as u16),
            _ => Err(format!("{field} entries must be ports 1-65535")),
        }
    };
    match value {
        Value::Array(items) => items.iter().map(parse_one).collect(),
        Value::String(text) => {
            let mut out = Vec::new();
            for part in text.split(|c: char| c == ',' || c.is_whitespace()) {
                let part = part.trim();
                if part.is_empty() {
                    continue;
                }
                out.push(
                    part.parse::<u16>()
                        .ok()
                        .filter(|p| *p > 0)
                        .ok_or_else(|| format!("invalid {field} port: {part}"))?,
                );
            }
            Ok(out)
        }
        Value::Number(_) => Ok(vec![parse_one(value)?]),
        _ => Err(format!("{field} must be an array or comma-separated string")),
    }
}

fn parse_u64_value(value: &Value) -> Option<u64> {
    match value {
        Value::Number(n) => n.as_u64().or_else(|| n.as_f64().map(|f| f.round() as u64)),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn parse_f64_value(value: &Value) -> Option<f64> {
    match value {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
}

fn fmt_interval(secs: u64) -> String {
    if secs % 3600 == 0 && secs >= 3600 {
        let h = secs / 3600;
        format!("{h}h")
    } else if secs % 60 == 0 && secs >= 60 {
        let m = secs / 60;
        format!("{m} min")
    } else {
        format!("{secs}s")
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

#[cfg(test)]
mod rotation_scheduler_tests {
    use super::*;

    fn temp_daemon(tag: &str) -> (Arc<Daemon>, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "rethinkd-unit-{tag}-{}-{}",
            std::process::id(),
            now_secs()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let daemon = Daemon::new(dir.join("config.json"), true, false);
        (daemon, dir)
    }

    #[test]
    fn rotation_tick_respects_enabled_and_due_time() {
        let (daemon, dir) = temp_daemon("tick");
        // Disabled: even a past due time must not do anything.
        daemon
            .cfg
            .update(|c| {
                c.proxy.rotation.enabled = false;
                c.proxy.rotation.last_at = 0;
                c.proxy.rotation.next_at = 1000;
            })
            .unwrap();
        daemon.rotation_tick(5000);
        assert_eq!(daemon.cfg.snapshot().proxy.rotation.last_at, 0);

        // Enabled but not due yet: still nothing.
        daemon
            .cfg
            .update(|c| {
                c.proxy.rotation.enabled = true;
                c.proxy.rotation.next_at = 2000;
            })
            .unwrap();
        daemon.rotation_tick(1999);
        assert_eq!(daemon.cfg.snapshot().proxy.rotation.last_at, 0);

        // Due: fires (fails fast because there are no profiles) and records
        // last_at / next_at / last_error without touching the active proxy.
        daemon.rotation_tick(2000);
        let rot = daemon.cfg.snapshot().proxy.rotation;
        assert!(rot.last_at > 0, "{rot:?}");
        assert!(rot.next_at > rot.last_at, "{rot:?}");
        assert!(rot.last_error.contains("at least two"), "{rot:?}");

        // Disabling clears the schedule and stops further ticks.
        daemon
            .cfg
            .update(|c| {
                c.proxy.rotation.enabled = false;
                c.proxy.rotation.next_at = 0;
                c.proxy.rotation.last_at = 0;
            })
            .unwrap();
        daemon.rotation_tick(i64::MAX / 2);
        assert_eq!(daemon.cfg.snapshot().proxy.rotation.last_at, 0);

        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn identifies_local_tor_profiles() {
        let mut p = ProxyProfile {
            name: "Tor-01".into(),
            kind: "socks5".into(),
            host: "127.0.0.1".into(),
            port: 9050,
            username: "tor01".into(),
            password: "x".into(),
            ..Default::default()
        };
        assert!(is_tor_profile(&p));
        p.port = 18081;
        assert!(is_tor_profile(&p));
        p.name = "WARP-01".into();
        p.username.clear();
        p.port = 18081;
        assert!(!is_tor_profile(&p));
        p.name = "Tor-02".into();
        p.host = "10.0.0.5".into();
        assert!(!is_tor_profile(&p));
    }
}

