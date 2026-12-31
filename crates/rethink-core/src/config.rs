//! Typed configuration with atomic persistence, token handling and safe import.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_LISTEN: &str = "127.0.0.1:8777";
pub const BLOCK_MODES: &[&str] = &["sinkhole", "nxdomain", "servfail", "refused"];
pub const MODES: &[&str] = &["both", "dns", "firewall"];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsConfig {
    pub enabled: bool,
    pub listen: Vec<String>,
    pub hijack: bool,
    pub upstream: UpstreamConfig,
    pub block_mode: String,
    pub log_size: usize,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: vec!["127.0.0.1:5300".into(), "127.0.0.42:53".into()],
            hijack: true,
            upstream: UpstreamConfig::default(),
            block_mode: "sinkhole".into(),
            log_size: 500,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct UpstreamConfig {
    #[serde(rename = "type")]
    pub kind: String,
    pub url: String,
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self {
            kind: "system".into(),
            url: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomList {
    pub id: String,
    pub url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BlocklistsConfig {
    pub categories: BTreeMap<String, bool>,
    pub custom: Vec<CustomList>,
}

impl Default for BlocklistsConfig {
    fn default() -> Self {
        Self {
            categories: BTreeMap::new(),
            custom: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DomainsConfig {
    /// Blocked rules: plain domains (`example.com`, suffix walk-up),
    /// wildcard subdomains (`*.example.com`) or regex rules (`re:^ads\d+\.`).
    pub block: Vec<String>,
    /// Allowed rules using the same syntax; takes priority over blocking.
    pub allow: Vec<String>,
    /// Local DNS rewrites: domain (or `*.domain`) -> IPv4/IPv6 address.
    pub rewrites: BTreeMap<String, String>,
}

impl Default for DomainsConfig {
    fn default() -> Self {
        Self {
            block: Vec::new(),
            allow: Vec::new(),
            rewrites: BTreeMap::new(),
        }
    }
}

/// Per-application layer bypasses. Each flag lets an application deliberately
/// opt out of one protection layer while other apps stay protected:
/// - `dns`: skip DNS blocklists/privacy presets (still uses the resolver)
/// - `firewall`: exempt the UID from the per-app filter/QUIC/IP rules
/// - `proxy`: exempt the UID from the transparent proxy redirect
/// - `hijack`: exempt the UID from the port-53 DNS redirect
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct AppBypass {
    pub dns: bool,
    pub firewall: bool,
    pub proxy: bool,
    pub hijack: bool,
}

impl AppBypass {
    pub fn all(self) -> bool {
        self.dns && self.firewall && self.proxy && self.hijack
    }
    pub fn any(self) -> bool {
        self.dns || self.firewall || self.proxy || self.hijack
    }
}

/// User-defined firewall rule, inspired by Rethink Android's custom firewall
/// rulesets. A rule can combine application scope, domains, destination
/// IP/CIDR ranges, protocol and ports. Domain criteria are enforced in the DNS
/// resolver and transparent proxy; network criteria become `RETHINK_APPS`
/// iptables/ip6tables rules attributed by a `rethink-rule:<id>` comment.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct FirewallRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    /// `block` drops matching traffic/queries; `allow` lets matching traffic
    /// bypass firewall rules and enabled blocklists for the targeted apps.
    pub action: String,
    /// Empty = all applications (universal rule).
    pub app_uids: Vec<u32>,
    /// Plain domain, `*.wildcard` or `re:<regex>` rules.
    pub domains: Vec<String>,
    /// Destination IPv4/IPv6 addresses or CIDRs.
    pub ips: Vec<String>,
    /// `any`, `tcp` or `udp`.
    pub protocol: String,
    /// Destination ports; empty = any port.
    pub ports: Vec<u16>,
    pub note: String,
}

impl Default for FirewallRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: true,
            action: "block".into(),
            app_uids: Vec::new(),
            domains: Vec::new(),
            ips: Vec::new(),
            protocol: "any".into(),
            ports: Vec::new(),
            note: String::new(),
        }
    }
}

impl FirewallRule {
    /// True when the rule targets network traffic and must therefore be
    /// emitted to iptables/ip6tables. Domain-only rules are enforced in the
    /// DNS resolver and transparent proxy instead.
    pub fn has_network_criteria(&self) -> bool {
        !self.ips.is_empty() || !self.ports.is_empty() || self.protocol != "any"
    }

    /// True when this rule applies to the given originating application UID.
    /// An empty `app_uids` list targets every application.
    pub fn applies_to_uid(&self, uid: Option<u32>) -> bool {
        self.app_uids.is_empty() || uid.map(|u| self.app_uids.contains(&u)).unwrap_or(false)
    }

    /// Match a queried hostname against the rule's plain, wildcard
    /// (`*.example.com`) or regex (`re:...`) domain criteria.
    pub fn matches_domain(&self, domain: &str) -> bool {
        self.domains
            .iter()
            .any(|rule| crate::blocklists::domain_rule_hit(domain, rule))
    }
}

fn sanitise_rule_id(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_dash = false;
        } else if (ch == '-' || ch == '_' || ch.is_whitespace()) && !out.is_empty() && !prev_dash {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 32 {
            break;
        }
    }
    out.trim_matches('-').to_string()
}

/// Validate and canonicalise a user firewall rule. `existing` is the current
/// rule list (used to keep ids unique); `replacing` is `Some(old_id)` when an
/// existing rule is being edited. Invalid domains, CIDRs, ports or protocols
/// are rejected with an actionable error.
pub fn normalise_firewall_rule(
    mut rule: FirewallRule,
    existing: &[FirewallRule],
    replacing: Option<&str>,
) -> Result<FirewallRule, String> {
    let supplied_id = rule.id.trim().to_string();
    rule.name = rule.name.trim().to_string();
    if rule.name.is_empty() {
        rule.name = "Rule".into();
    }
    if rule.name.chars().count() > 80 {
        return Err("rule name must be at most 80 characters".into());
    }
    rule.action = rule.action.trim().to_ascii_lowercase();
    if rule.action != "block" && rule.action != "allow" {
        return Err("rule action must be block or allow".into());
    }
    rule.protocol = rule.protocol.trim().to_ascii_lowercase();
    if rule.protocol.is_empty() {
        rule.protocol = "any".into();
    }
    if !matches!(rule.protocol.as_str(), "any" | "tcp" | "udp") {
        return Err("rule protocol must be any, tcp or udp".into());
    }
    let mut uids = Vec::new();
    for uid in std::mem::take(&mut rule.app_uids) {
        if !uids.contains(&uid) {
            uids.push(uid);
        }
    }
    if uids.len() > 256 {
        return Err("rule supports at most 256 application UIDs".into());
    }
    uids.sort_unstable();
    rule.app_uids = uids;

    let mut domains = Vec::new();
    for raw in std::mem::take(&mut rule.domains) {
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        let norm = crate::blocklists::normalise_domain_rule(raw)
            .map_err(|e| format!("invalid domain rule '{raw}': {e}"))?;
        if !domains.contains(&norm) {
            domains.push(norm);
        }
    }
    if domains.len() > 128 {
        return Err("rule supports at most 128 domain rules".into());
    }
    rule.domains = domains;

    let mut ips = Vec::new();
    for raw in std::mem::take(&mut rule.ips) {
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        let (_, norm) = crate::firewall::normalize_cidr(raw)
            .ok_or_else(|| format!("invalid IP/CIDR '{raw}'"))?;
        if !ips.contains(&norm) {
            ips.push(norm);
        }
    }
    if ips.len() > 128 {
        return Err("rule supports at most 128 IP/CIDR entries".into());
    }
    rule.ips = ips;

    let mut ports = Vec::new();
    for port in std::mem::take(&mut rule.ports) {
        if port == 0 {
            return Err("rule ports must be between 1 and 65535".into());
        }
        if !ports.contains(&port) {
            ports.push(port);
        }
    }
    if ports.len() > 128 {
        return Err("rule supports at most 128 ports".into());
    }
    ports.sort_unstable();
    rule.ports = ports;

    rule.note = rule.note.trim().to_string();
    if rule.note.chars().count() > 500 {
        return Err("rule note must be at most 500 characters".into());
    }

    // A rule with no app scope and no domain/IP/protocol/port criterion would
    // match every packet and query on the machine. Reject it to avoid an
    // accidental system-wide blackhole; app-only rules remain valid.
    if rule.app_uids.is_empty()
        && rule.domains.is_empty()
        && rule.ips.is_empty()
        && rule.ports.is_empty()
        && rule.protocol == "any"
    {
        return Err("rule needs at least one app, domain, IP, port or protocol criterion".into());
    }

    let base = if supplied_id.is_empty() {
        if let Some(old) = replacing {
            old.to_string()
        } else {
            let derived = sanitise_rule_id(&rule.name);
            if derived.is_empty() { "rule".to_string() } else { derived }
        }
    } else {
        let id = sanitise_rule_id(&supplied_id);
        if id.is_empty() {
            return Err("rule id must contain letters or digits".into());
        }
        id
    };
    let mut candidate = if base.is_empty() { "rule".to_string() } else { base };
    let collides = |id: &str| {
        existing
            .iter()
            .any(|r| r.id == id && Some(r.id.as_str()) != replacing)
    };
    if collides(&candidate) {
        if supplied_id.is_empty() {
            let stem = candidate.clone();
            let mut n = 2u32;
            loop {
                let next = format!("{stem}-{n}");
                if !collides(&next) {
                    candidate = next;
                    break;
                }
                n += 1;
            }
        } else {
            return Err(format!("rule id '{candidate}' already exists"));
        }
    }
    rule.id = candidate;
    Ok(rule)
}

/// Find the first matching enabled firewall rule for a hostname and app UID.
/// Allow rules are checked before block rules and win, matching the global
/// allow-list precedence ("allow wins").
pub fn match_domain_firewall_rule<'a>(
    rules: &'a [FirewallRule],
    domain: &str,
    uid: Option<u32>,
) -> Option<&'a FirewallRule> {
    let find = |action: &str| {
        rules.iter().find(|r| {
            r.enabled
                && r.action == action
                && r.applies_to_uid(uid)
                && r.matches_domain(domain)
        })
    };
    find("allow").or_else(|| find("block"))
}

/// Validate and canonicalise a full rule list (used on config import).
pub fn normalise_firewall_rules(rules: &mut Vec<FirewallRule>) -> Result<(), String> {
    let mut out = Vec::new();
    for rule in std::mem::take(rules) {
        let label = if rule.name.trim().is_empty() {
            rule.id.clone()
        } else {
            rule.name.clone()
        };
        let norm = normalise_firewall_rule(rule, &out, None)
            .map_err(|e| format!("firewall rule '{label}': {e}"))?;
        out.push(norm);
    }
    if out.len() > 256 {
        return Err("at most 256 custom firewall rules are supported".into());
    }
    *rules = out;
    Ok(())
}

/// Best-effort cleanup when loading an existing config file: keep valid rules
/// and silently drop malformed entries so an upgrade never prevents startup.
pub fn sanitise_firewall_rules(rules: &mut Vec<FirewallRule>) {
    let mut out = Vec::new();
    for rule in std::mem::take(rules) {
        if let Ok(norm) = normalise_firewall_rule(rule, &out, None) {
            out.push(norm);
        }
        if out.len() >= 256 {
            break;
        }
    }
    *rules = out;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct FirewallConfig {
    pub enabled: bool,
    pub policy: String,
    pub apps: BTreeMap<String, String>,
    /// Per-UID privacy preset id sourced from Rethink Android-style curated
    /// categories and internet privacy lists (e.g. "strict", "ads-trackers").
    pub app_presets: BTreeMap<String, String>,
    /// Per-UID bypass flags for the DNS, firewall and proxy layers.
    pub app_bypass: BTreeMap<String, AppBypass>,
    /// Drop outbound QUIC (UDP/443) so applications fall back to TCP when
    /// the transparent proxy is active.
    pub block_quic: bool,
    /// Destination IPv4/IPv6 CIDRs dropped in the firewall chain.
    pub ip_denylist: Vec<String>,
    /// User-defined firewall rules (create/edit/toggle/delete via API/UI/CLI).
    pub rules: Vec<FirewallRule>,
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            policy: "allow".into(),
            apps: BTreeMap::new(),
            app_presets: BTreeMap::new(),
            app_bypass: BTreeMap::new(),
            block_quic: false,
            ip_denylist: Vec::new(),
            rules: Vec::new(),
        }
    }
}

/// A saved upstream proxy profile (imported from a list, URL or JSON, or a
/// WireGuard `.conf` imported through the userspace wireproxy helper).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ProxyProfile {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub bypass_lan: bool,
    pub bypass_domains: Vec<String>,
    /// True when this profile was imported from a WireGuard `.conf` and is
    /// backed by a local loopback SOCKS5 listener started via `wireproxy`.
    pub wireguard: bool,
    /// Internal id of the sanitized WireGuard config stored under
    /// `<config dir>/wireguard/<wg_id>.conf` (private key never in JSON).
    pub wg_id: String,
    /// Optional exit country/region label (e.g. `US`, `DE`, `Netherlands`).
    pub country: String,
}

impl Default for ProxyProfile {
    fn default() -> Self {
        Self {
            name: String::new(),
            kind: "http".into(),
            host: String::new(),
            port: 0,
            username: String::new(),
            password: String::new(),
            bypass_lan: true,
            bypass_domains: Vec::new(),
            wireguard: false,
            wg_id: String::new(),
            country: String::new(),
        }
    }
}

/// One exit used by rotation within the reuse-cooldown window.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct RotationRecord {
    /// Public IP observed through this exit (empty when only the profile was
    /// selected manually and no IP check was performed).
    pub ip: String,
    /// Stable identity of the saved profile (WireGuard id or endpoint+name).
    pub profile_key: String,
    /// Human-readable profile name.
    pub profile: String,
    /// Unix seconds when this exit was used.
    pub at: i64,
}

impl Default for RotationRecord {
    fn default() -> Self {
        Self {
            ip: String::new(),
            profile_key: String::new(),
            profile: String::new(),
            at: 0,
        }
    }
}

/// Default automatic rotation interval: 30 minutes per exit.
pub const ROTATION_DEFAULT_INTERVAL_SECS: u64 = 30 * 60;

/// How long an exit stays out of rotation before it may be reused: one full
/// pass through the saved pool at the configured interval, capped at 2.5
/// hours (150 minutes) so large pools do not lock exits for a whole day.
/// Rotation still never reuses the current IP/profile within the cooldown.
pub fn rotation_cooldown_secs(profile_count: usize, interval_secs: u64) -> i64 {
    const MAX_COOLDOWN_SECS: i64 = 150 * 60;
    let interval = interval_secs.max(1) as i64;
    let count = profile_count.max(2) as i64;
    let cap = MAX_COOLDOWN_SECS.max(interval);
    interval.saturating_mul(count).clamp(interval, cap)
}

/// Automatic public-IP rotation through the saved proxy profiles.
///
/// Rotation switches to saved profiles in order, verifies each candidate's
/// exit public IP through the proxy tunnel, and records every used IP/profile.
/// An exit or profile stays in cooldown per `rotation_cooldown_secs` (one
/// pool pass, capped at 2.5 hours), so each rotation changes the visible IP.
/// If every fresh exit is exhausted rotation waits clearly instead of
/// repeating an IP.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyRotationConfig {
    pub enabled: bool,
    /// Seconds between automatic rotations (minimum 1, maximum 30 days).
    pub interval_secs: u64,
    /// Unix seconds of the last rotation attempt (success or failure).
    pub last_at: i64,
    /// Unix seconds when the next automatic rotation is due (0 = not scheduled).
    pub next_at: i64,
    /// Index of the last successfully activated profile (-1 = none).
    pub last_index: i64,
    /// Descriptive name of the last successfully activated profile.
    pub last_profile: String,
    /// Public IP observed through the last successfully activated proxy.
    pub last_ip: String,
    /// Last rotation failure, empty when the last attempt succeeded.
    pub last_error: String,
    /// Recently used exits (IPs + profiles); entries older than the reuse
    /// cooldown are pruned automatically.
    pub history: Vec<RotationRecord>,
}

impl Default for ProxyRotationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_secs: ROTATION_DEFAULT_INTERVAL_SECS,
            last_at: 0,
            next_at: 0,
            last_index: -1,
            last_profile: String::new(),
            last_ip: String::new(),
            last_error: String::new(),
            history: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyConfig {
    pub enabled: bool,
    #[serde(rename = "type")]
    pub kind: String,
    pub host: String,
    pub port: u16,
    /// Local transparent-listener / redirect port. 0 means "reuse port" for
    /// compatibility with existing configurations.
    pub local_port: u16,
    pub username: String,
    pub password: String,
    pub bypass_lan: bool,
    pub bypass_domains: Vec<String>,
    /// Destination CIDRs that must bypass the transparent redirect. Local
    /// tunnel helpers (Cloudflare WARP / usque, bridge clients, external proxy
    /// dialers) connect to public endpoints; without an exemption those
    /// connections would be redirected back into our own proxy and loop.
    pub exempt_cidrs: Vec<String>,
    /// Local user IDs whose outbound TCP must bypass the transparent redirect.
    /// Needed for helper daemons such as system Tor (which dials Tor relays
    /// directly); otherwise their own connections loop back through us.
    pub exempt_uids: Vec<u32>,
    /// Imported proxy list shown on the Proxy page.
    pub profiles: Vec<ProxyProfile>,
    /// Timed public-IP rotation across the saved profiles.
    pub rotation: ProxyRotationConfig,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            kind: "http".into(),
            host: String::new(),
            port: 0,
            local_port: 0,
            username: String::new(),
            password: String::new(),
            bypass_lan: true,
            bypass_domains: Vec::new(),
            exempt_cidrs: default_exempt_cidrs(),
            exempt_uids: Vec::new(),
            profiles: Vec::new(),
            rotation: ProxyRotationConfig::default(),
        }
    }
}

/// Cloudflare WARP endpoint ranges used by the bundled/documented bypass helper
/// (`usque` MASQUE over HTTP/2, WireGuard). Traffic to these ranges bypasses the
/// transparent redirect so the tunnel itself never loops through our proxy.
pub fn default_exempt_cidrs() -> Vec<String> {
    vec![
        "162.159.192.0/20".into(),
        "188.114.96.0/22".into(),
        "2606:4700:103::/48".into(),
        // Tailscale overlay/MagicDNS ranges stay directly reachable as well;
        // firewall chains also carry explicit tailscale0 returns.
        "100.64.0.0/10".into(),
        "100.100.100.100/32".into(),
        "fd7a:115c:a1e0::/48".into(),
    ]
}

impl ProxyConfig {
    /// Port of the local transparent-proxy listener that iptables REDIRECTs to.
    /// Never reuse `port` by default: `port` is the *upstream* proxy port, which
    /// is commonly a local SOCKS listener (Tor/ss-local/wireproxy) on the very
    /// same loopback address; binding the listener there would collide with it
    /// (or shadow it and loop into ourselves). An explicit `local_port` wins.
    pub fn listen_port(&self) -> u16 {
        if self.local_port != 0 {
            self.local_port
        } else {
            18080
        }
    }
}

/// Snapshot of protection/DNS settings captured before bypass activation so
/// turning bypass off restores them (and tears down the bypass tunnel).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct BypassRollback {
    pub dns_enabled: bool,
    pub dns_upstream: UpstreamConfig,
    pub dns_hijack: bool,
    pub protected: bool,
}

impl Default for BypassRollback {
    fn default() -> Self {
        Self {
            dns_enabled: true,
            dns_upstream: UpstreamConfig::default(),
            dns_hijack: true,
            protected: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BypassConfig {
    pub enabled: bool,
    pub auto_select: bool,
    /// doh | dot | plain | system
    pub prefer: String,
    /// auto | cloudflare | google | quad9 | adguard | custom
    pub provider: String,
    pub custom_doh: String,
    pub custom_dot: String,
    pub probe_on_start: bool,
    pub last_selected: String,
    pub last_probe_at: i64,
    /// Pre-bypass DNS/protection state restored when bypass is disabled.
    pub rollback: Option<BypassRollback>,
    /// Remember that proxy rotation was active before bypass was disabled so
    /// re-activating bypass can resume the timed schedule.
    pub paused_rotation: bool,
}

impl Default for BypassConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            auto_select: true,
            prefer: "doh".into(),
            provider: "auto".into(),
            custom_doh: String::new(),
            custom_dot: String::new(),
            probe_on_start: false,
            last_selected: String::new(),
            last_probe_at: 0,
            rollback: None,
            paused_rotation: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SettingsConfig {
    pub theme: String,
    pub start_protected: bool,
    pub log_level: String,
    pub listen: String,
}

impl Default for SettingsConfig {
    fn default() -> Self {
        Self {
            theme: "dark".into(),
            start_protected: true,
            log_level: "info".into(),
            listen: DEFAULT_LISTEN.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ConfigData {
    pub protected: bool,
    pub dns: DnsConfig,
    pub blocklists: BlocklistsConfig,
    pub domains: DomainsConfig,
    pub firewall: FirewallConfig,
    pub proxy: ProxyConfig,
    pub bypass: BypassConfig,
    pub settings: SettingsConfig,
}

impl Default for ConfigData {
    fn default() -> Self {
        Self {
            protected: true,
            dns: DnsConfig::default(),
            blocklists: BlocklistsConfig::default(),
            domains: DomainsConfig::default(),
            firewall: FirewallConfig::default(),
            proxy: ProxyConfig::default(),
            bypass: BypassConfig::default(),
            settings: SettingsConfig::default(),
        }
    }
}

pub struct ConfigStore {
    path: PathBuf,
    token_path: PathBuf,
    lock: Mutex<ConfigData>,
}

impl ConfigStore {
    pub fn new(path: impl Into<PathBuf>, token_path: Option<PathBuf>) -> Self {
        let path = path.into();
        let token_path = token_path.unwrap_or_else(|| path.parent().unwrap_or(Path::new(".")).join("token"));
        let store = Self {
            path,
            token_path,
            lock: Mutex::new(ConfigData::default()),
        };
        store.load();
        store
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn token_path(&self) -> &Path {
        &self.token_path
    }

    fn load(&self) {
        let backup = self.path.with_extension("json.bak");
        let parse = |path: &Path| -> Option<ConfigData> {
            fs::read_to_string(path)
                .ok()
                .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
                .and_then(|value| serde_json::from_value::<ConfigData>(value).ok())
        };
        let mut data = match parse(&self.path) {
            Some(parsed) => parsed,
            None => {
                if self.path.exists() {
                    // Never silently discard a user's settings on a corrupt or
                    // partially-written file: keep the broken copy for
                    // inspection and recover the last known-good backup.
                    let stamp = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let corrupt = self.path.with_extension(format!("json.corrupt-{stamp}"));
                    let _ = fs::rename(&self.path, &corrupt);
                    match parse(&backup) {
                        Some(recovered) => {
                            eprintln!(
                                "config: recovered previous settings from {} (corrupt file kept at {})",
                                backup.display(),
                                corrupt.display()
                            );
                            recovered
                        }
                        None => ConfigData::default(),
                    }
                } else {
                    // A package upgrade or interrupted move may leave only the
                    // backup behind; restore it instead of resetting to defaults.
                    parse(&backup).unwrap_or_default()
                }
            }
        };
        // Seed every built-in category so the UI always sees it.
        for cat in crate::blocklists::CATEGORIES {
            data.blocklists
                .categories
                .entry(cat.id.to_string())
                .or_insert(cat.default);
        }
        sanitise_firewall_rules(&mut data.firewall.rules);
        *self.lock.lock().unwrap() = data;
    }

    pub fn save_locked(&self, data: &ConfigData) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create config dir: {e}"))?;
        }
        let text = serde_json::to_string_pretty(data).map_err(|e| e.to_string())?;
        // Keep the last valid config as a same-directory backup so an update,
        // crash or truncated write can never reset user settings to defaults.
        let existing_valid = fs::read_to_string(&self.path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .and_then(|value| serde_json::from_value::<ConfigData>(value).ok())
            .is_some();
        if existing_valid {
            let backup = self.path.with_extension("json.bak");
            let tmp_bak = self.path.with_extension("json.bak.tmp");
            if fs::copy(&self.path, &tmp_bak).is_ok() {
                set_private_mode(&tmp_bak);
                preserve_group(&self.path, &tmp_bak);
                let _ = fs::rename(&tmp_bak, &backup);
            }
        }
        let tmp = self.path.with_extension("tmp");
        fs::write(&tmp, text).map_err(|e| format!("write config: {e}"))?;
        set_private_mode(&tmp);
        preserve_group(&self.path, &tmp);
        fs::rename(&tmp, &self.path).map_err(|e| format!("replace config: {e}"))?;
        Ok(())
    }

    pub fn save(&self) -> Result<(), String> {
        let guard = self.lock.lock().unwrap();
        self.save_locked(&guard)
    }

    pub fn snapshot(&self) -> ConfigData {
        self.lock.lock().unwrap().clone()
    }

    pub fn with<R>(&self, f: impl FnOnce(&ConfigData) -> R) -> R {
        let guard = self.lock.lock().unwrap();
        f(&guard)
    }

    /// Mutate the config and persist it atomically.
    pub fn update(&self, f: impl FnOnce(&mut ConfigData)) -> Result<(), String> {
        let mut guard = self.lock.lock().unwrap();
        let mut next = guard.clone();
        f(&mut next);
        self.save_locked(&next)?;
        *guard = next;
        Ok(())
    }

    /// Mutate without persisting (used for multi-step updates).
    pub fn update_memory(&self, f: impl FnOnce(&mut ConfigData)) {
        let mut guard = self.lock.lock().unwrap();
        f(&mut guard);
    }

    /// Export configuration as JSON (never includes the API token).
    pub fn export_value(&self) -> Value {
        serde_json::to_value(self.snapshot()).unwrap_or_else(|_| Value::Object(Default::default()))
    }

    /// Merge a partial/exported configuration, validating keys and types.
    pub fn import_value(&self, payload: &Value) -> Result<(), String> {
        let obj = payload.as_object().ok_or_else(|| "config must be a JSON object".to_string())?;
        let allowed = ["protected", "dns", "blocklists", "domains", "firewall", "proxy", "bypass", "settings"];
        for key in obj.keys() {
            if !allowed.contains(&key.as_str()) {
                return Err(format!("unknown config keys: {key}"));
            }
        }
        if let Some(v) = obj.get("protected") {
            if !v.is_boolean() {
                return Err("protected must be a boolean".into());
            }
        }
        for key in ["dns", "blocklists", "domains", "firewall", "proxy", "bypass", "settings"] {
            if let Some(v) = obj.get(key) {
                if !v.is_object() {
                    return Err(format!("{key} must be a JSON object"));
                }
            }
        }
        let mut guard = self.lock.lock().unwrap();
        let mut merged = serde_json::to_value(&*guard).map_err(|e| e.to_string())?;
        let mo = merged.as_object_mut().unwrap();
        for (k, v) in obj {
            if k == "settings" {
                let incoming = v.as_object().unwrap();
                let settings = mo.entry("settings").or_insert_with(|| serde_json::json!({}));
                let so = settings.as_object_mut().unwrap();
                for field in ["theme", "log_level", "start_protected"] {
                    if let Some(val) = incoming.get(field) {
                        so.insert(field.to_string(), val.clone());
                    }
                }
            } else {
                mo.insert(k.clone(), v.clone());
            }
        }
        let mut next: ConfigData = serde_json::from_value(merged).map_err(|e| format!("invalid config: {e}"))?;
        next.settings.listen = guard.settings.listen.clone();
        normalise_firewall_rules(&mut next.firewall.rules)?;
        if !BLOCK_MODES.contains(&next.dns.block_mode.as_str()) {
            next.dns.block_mode = "sinkhole".into();
        }
        if next.proxy.rotation.interval_secs == 0 {
            next.proxy.rotation.interval_secs = ROTATION_DEFAULT_INTERVAL_SECS;
        }
        const MAX_ROTATE_SECS: u64 = 30 * 24 * 3600;
        if next.proxy.rotation.interval_secs > MAX_ROTATE_SECS {
            next.proxy.rotation.interval_secs = MAX_ROTATE_SECS;
        }
        let cooldown = rotation_cooldown_secs(
            next.proxy.profiles.len(),
            next.proxy.rotation.interval_secs,
        );
        let rot = &mut next.proxy.rotation;
        if rot.last_index < -1 {
            rot.last_index = -1;
        }
        // Keep only bounded, correctly timestamped recent history. Future
        // timestamps are clamped to "now" so imported configs cannot pin an
        // exit in cooldown forever.
        let now = now_secs();
        rot.history.retain(|r| r.at > 0 && r.at <= now + 300);
        for rec in &mut rot.history {
            if rec.at > now {
                rec.at = now;
            }
        }
        rot.history.retain(|r| r.at >= now - cooldown);
        if rot.history.len() > 512 {
            let skip = rot.history.len() - 512;
            rot.history.drain(0..skip);
        }
        for cat in crate::blocklists::CATEGORIES {
            next.blocklists
                .categories
                .entry(cat.id.to_string())
                .or_insert(cat.default);
        }
        // Preserve runtime-only listen rules
        self.save_locked(&next)?;
        *guard = next;
        Ok(())
    }

    pub fn data(&self) -> MutexGuard<'_, ConfigData> {
        self.lock.lock().unwrap()
    }

    pub fn token(&self) -> String {
        if let Ok(existing) = fs::read_to_string(&self.token_path) {
            let trimmed = existing.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        let value = random_token(32);
        if let Some(parent) = self.token_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        write_token_file(&self.token_path, &value);
        value
    }

    pub fn rotate_token(&self) -> String {
        let value = random_token(32);
        write_token_file(&self.token_path, &value);
        value
    }
}

fn write_token_file(path: &Path, value: &str) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = path.with_extension("tmp");
    if fs::write(&tmp, format!("{value}\n")).is_ok() {
        set_private_mode(&tmp);
        preserve_group(path, &tmp);
        if fs::rename(&tmp, path).is_ok() {
            return;
        }
    }
    let _ = fs::write(path, format!("{value}\n"));
    set_private_mode(path);
}

/// Restrict a config/token file to owner+group read/write on Unix.
pub fn set_private_mode(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o640));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Keep the group of an existing file when atomically replacing it, so a root
/// daemon does not cut off the desktop user that shares the config directory.
pub fn preserve_group(existing: &Path, replacement: &Path) {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = fs::metadata(existing) {
            let gid = meta.gid();
            if gid != 0 {
                if let Ok(cpath) = CString::new(replacement.as_os_str().as_bytes()) {
                    unsafe {
                        let _ = libc::chown(cpath.as_ptr(), u32::MAX, gid);
                    }
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (existing, replacement);
    }
}

pub fn random_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    let ok = fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut buf)).is_ok();
    if !ok {
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
            ^ (std::process::id() as u128) << 32;
        for (i, b) in buf.iter_mut().enumerate() {
            *b = ((seed.wrapping_mul(i as u128 + 1) >> ((i % 16) * 8)) & 0xff) as u8;
        }
    }
    let mut out = String::with_capacity(bytes * 2);
    for b in buf {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}
