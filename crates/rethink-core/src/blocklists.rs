//! Blocklists: built-in categories, custom URL lists and per-domain overrides.
//!
//! Formats understood: hosts, plain domains, dnsmasq and Adblock-style
//! `||domain^` rules. Matching walks from the full name up to the TLD.

use crate::config::CustomList;
use crate::http_client;
use regex_lite::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

#[derive(Debug, Clone, Copy)]
pub struct Category {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub default: bool,
    pub format: &'static str,
    pub source: &'static str,
}

/// Selectable public blocklists shown as "Add" presets in the app. Sources
/// are small/medium popular lists that don't require an account and are
/// reachable on typical filtered campus networks (GitHub raw / OISD / etc.).
#[derive(Debug, Clone, Copy)]
pub struct Preset {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub url: &'static str,
}

pub const PRESETS: &[Preset] = &[
    Preset {
        id: "hagezi-pro-mini",
        name: "HaGeZi PRO mini",
        description: "Ads, trackers, telemetry, malware, phishing and scam domains (recommended balanced list).",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.mini.txt",
    },
    Preset {
        id: "hagezi-tif-mini",
        name: "HaGeZi Threat Intelligence mini",
        description: "Malware, phishing, scam and command-and-control domains from threat intelligence feeds.",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini.txt",
    },
    Preset {
        id: "phishing-army",
        name: "Phishing Army",
        description: "Community phishing domain blocklist aggregated from PhishTank, OpenPhish, CERT.PL and others.",
        url: "https://phishing.army/download/phishing_army_blocklist_extended.txt",
    },
    Preset {
        id: "hagezi-nsfw",
        name: "HaGeZi NSFW",
        description: "Adult content domains (wildcard/domain list).",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw.txt",
    },
    Preset {
        id: "hagezi-social",
        name: "HaGeZi Social",
        description: "Social media and networking domains.",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/social.txt",
    },
    Preset {
        id: "hagezi-gambling-mini",
        name: "HaGeZi Gambling mini",
        description: "Gambling and betting domains.",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/gambling.mini.txt",
    },
    Preset {
        id: "oisd-big",
        name: "OISD Big",
        description: "Popular comprehensive ads, tracking and malicious-domain blocklist.",
        url: "https://big.oisd.nl/domainswild",
    },
    Preset {
        id: "stevenblack-fakenews",
        name: "StevenBlack Fake News",
        description: "Fake news and clickbait domains.",
        url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews-only/hosts",
    },
];

pub const CATEGORIES: &[Category] = &[
    Category {
        id: "ads",
        name: "Ads",
        description: "Ad networks and advertising domains (StevenBlack unified hosts).",
        default: true,
        format: "hosts",
        source: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
    },
    Category {
        id: "malware",
        name: "Malware & phishing",
        description: "Malware, ransomware and phishing hostnames (Spam404).",
        default: true,
        format: "domains",
        source: "https://raw.githubusercontent.com/Spam404/lists/master/main-blacklist.txt",
    },
    Category {
        id: "tracking",
        name: "Trackers & telemetry",
        description: "Analytics, tracking and telemetry endpoints (AdGuard).",
        default: true,
        format: "adblock",
        source: "https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/SpywareFilter/sections/tracking_servers.txt",
    },
    Category {
        id: "social",
        name: "Social media",
        description: "Social networking and messaging domains (StevenBlack social list).",
        default: false,
        format: "hosts",
        source: "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/social-only/hosts",
    },
    Category {
        id: "gambling",
        name: "Gambling",
        description: "Gambling, casino and betting domains (StevenBlack gambling list).",
        default: false,
        format: "hosts",
        source: "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/gambling-only/hosts",
    },
    Category {
        id: "adult",
        name: "Adult content",
        description: "Adult/pornographic domains (StevenBlack porn list).",
        default: false,
        format: "hosts",
        source: "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts",
    },
    Category {
        id: "crypto",
        name: "Crypto miners",
        description: "Browser mining and cryptojacking scripts/domains (AdGuard).",
        default: false,
        format: "adblock",
        source: "https://raw.githubusercontent.com/AdguardTeam/AdguardFilters/master/BaseFilter/sections/cryptominers.txt",
    },
];

pub const BUILTIN: &[&str] = &[
    "doubleclick.net",
    "googleadservices.com",
    "googlesyndication.com",
    "google-analytics.com",
    "adservice.google.com",
    "pagead2.googlesyndication.com",
    "adnxs.com",
    "scorecardresearch.com",
    "quantserve.com",
    "criteo.com",
    "criteo.net",
    "moatads.com",
    "amazon-adsystem.com",
    "taboola.com",
    "outbrain.com",
    "connect.facebook.net",
    "bat.bing.com",
    "hotjar.com",
    "mixpanel.com",
    "amplitude.com",
    "segment.io",
    "branch.io",
    "appsflyer.com",
    "adjust.com",
    "app-measurement.com",
    "crashlytics.com",
    "sentry.io",
    "telemetry.microsoft.com",
    "data.microsoft.com",
    "arc.msn.com",
    "v10.events.data.microsoft.com",
    "telemetry.mozilla.org",
    "telemetry.reddit.com",
    "ads.yahoo.com",
    "advertising.com",
    "openx.net",
    "pubmatic.com",
    "rubiconproject.com",
    "casalemedia.com",
    "smartadserver.com",
    "yandex.ru",
    "mc.yandex.ru",
];

/// Per-application privacy presets, inspired by the inter-app / per-app
/// ruleset model used by Rethink (Android), curated categories and public
/// privacy lists (StevenBlack, Spam404, AdGuard, HaGeZi, OISD). Each preset
/// can be attached to one UID so that browser stays filtered while a banking
/// or work app keeps working, or vice versa.
#[derive(Debug, Clone, Copy)]
pub struct AppPreset {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub source: &'static str,
    pub categories: &'static [&'static str],
    /// Always-applied curated domains for the preset (suffix matched).
    pub domains: &'static [&'static str],
}

const ADS_TRACKER_DOMAINS: &[&str] = &[
    "doubleclick.net",
    "googlesyndication.com",
    "google-analytics.com",
    "googletagmanager.com",
    "adservice.google.com",
    "pagead2.googlesyndication.com",
    "adnxs.com",
    "scorecardresearch.com",
    "quantserve.com",
    "criteo.com",
    "criteo.net",
    "moatads.com",
    "amazon-adsystem.com",
    "taboola.com",
    "outbrain.com",
    "connect.facebook.net",
    "bat.bing.com",
    "hotjar.com",
    "mixpanel.com",
    "amplitude.com",
    "segment.io",
    "branch.io",
    "appsflyer.com",
    "adjust.com",
    "app-measurement.com",
    "crashlytics.com",
    "sentry.io",
    "ads.yahoo.com",
    "advertising.com",
    "openx.net",
    "pubmatic.com",
    "rubiconproject.com",
    "casalemedia.com",
    "smartadserver.com",
];

const TELEMETRY_DOMAINS: &[&str] = &[
    "telemetry.microsoft.com",
    "data.microsoft.com",
    "arc.msn.com",
    "v10.events.data.microsoft.com",
    "telemetry.mozilla.org",
    "telemetry.reddit.com",
    "incoming.telemetry.mozilla.org",
    "metrics.icloud.com",
    "metrics.apple.com",
    "device-metrics-us.amazon.com",
];

const SOCIAL_DOMAINS: &[&str] = &[
    "facebook.com",
    "fbcdn.net",
    "instagram.com",
    "threads.net",
    "tiktok.com",
    "x.com",
    "twitter.com",
    "snapchat.com",
    "reddit.com",
    "linkedin.com",
    "pinterest.com",
    "discord.com",
];

const ADULT_DOMAINS: &[&str] = &[
    "pornhub.com",
    "xvideos.com",
    "xnxx.com",
    "xhamster.com",
    "redtube.com",
    "youporn.com",
    "onlyfans.com",
    "chaturbate.com",
];

const GAMBLING_DOMAINS: &[&str] = &[
    "bet365.com",
    "draftkings.com",
    "fanduel.com",
    "pokerstars.com",
    "1xbet.com",
    "betway.com",
    "williamhill.com",
    "bovada.lv",
];

const CRYPTO_DOMAINS: &[&str] = &[
    "coinhive.com",
    "coin-hive.com",
    "cryptoloot.pro",
    "webminepool.com",
    "authedmine.com",
    "jsecoin.com",
    "minero.cc",
];

pub const APP_PRESETS: &[AppPreset] = &[
    AppPreset {
        id: "balanced",
        name: "Balanced privacy",
        description: "Ads, trackers and malware blocked for this app (recommended).",
        source: "Rethink-style curated rulesets + StevenBlack / Spam404 / AdGuard public lists",
        categories: &["ads", "malware", "tracking"],
        domains: ADS_TRACKER_DOMAINS,
    },
    AppPreset {
        id: "strict",
        name: "Strict privacy",
        description: "Ads, trackers, malware, telemetry and social trackers blocked for this app.",
        source: "Rethink-style curated rulesets + AdGuard / HaGeZi / StevenBlack public lists",
        categories: &["ads", "malware", "tracking", "crypto"],
        domains: &[
            "doubleclick.net",
            "googlesyndication.com",
            "google-analytics.com",
            "googletagmanager.com",
            "facebook.net",
            "facebook.com",
            "instagram.com",
            "app-measurement.com",
            "crashlytics.com",
            "adjust.com",
            "appsflyer.com",
            "branch.io",
            "hotjar.com",
            "mixpanel.com",
            "amplitude.com",
            "segment.io",
            "scorecardresearch.com",
            "quantserve.com",
            "criteo.com",
            "taboola.com",
            "outbrain.com",
            "adnxs.com",
            "amazon-adsystem.com",
            "coinhive.com",
            "cryptoloot.pro",
        ],
    },
    AppPreset {
        id: "ads-trackers",
        name: "Ads & trackers",
        description: "Advertising and analytics/tracking endpoints only.",
        source: "StevenBlack hosts + AdGuard tracking filter + curated ad networks",
        categories: &["ads", "tracking"],
        domains: ADS_TRACKER_DOMAINS,
    },
    AppPreset {
        id: "malware",
        name: "Malware & phishing",
        description: "Malware, ransomware, phishing and command-and-control domains.",
        source: "Spam404 + HaGeZi Threat Intelligence + Phishing Army public lists",
        categories: &["malware"],
        domains: &[],
    },
    AppPreset {
        id: "telemetry",
        name: "Telemetry & analytics",
        description: "OS, vendor and app analytics/telemetry endpoints.",
        source: "Rethink-style telemetry ruleset + curated vendor telemetry domains",
        categories: &["tracking"],
        domains: TELEMETRY_DOMAINS,
    },
    AppPreset {
        id: "social",
        name: "Social media",
        description: "Social networking, messaging and short-video domains.",
        source: "StevenBlack social list + curated social domains",
        categories: &["social"],
        domains: SOCIAL_DOMAINS,
    },
    AppPreset {
        id: "adult",
        name: "Adult content",
        description: "Adult/pornographic domains.",
        source: "StevenBlack porn list + HaGeZi NSFW + curated domains",
        categories: &["adult"],
        domains: ADULT_DOMAINS,
    },
    AppPreset {
        id: "gambling",
        name: "Gambling",
        description: "Gambling, casino and betting domains.",
        source: "StevenBlack gambling list + HaGeZi Gambling + curated domains",
        categories: &["gambling"],
        domains: GAMBLING_DOMAINS,
    },
    AppPreset {
        id: "crypto",
        name: "Crypto miners",
        description: "Browser mining and cryptojacking domains.",
        source: "AdGuard cryptominers filter + curated mining pools",
        categories: &["crypto"],
        domains: CRYPTO_DOMAINS,
    },
];

pub fn app_preset(id: &str) -> Option<&'static AppPreset> {
    APP_PRESETS.iter().find(|p| p.id == id)
}

/// JSON catalog for the app UI: names, descriptions, provenance and rule
/// counts so users know exactly where each per-app privacy preset comes from.
pub fn app_preset_catalog() -> Vec<Value> {
    APP_PRESETS
        .iter()
        .map(|p| {
            json!({
                "id": p.id,
                "name": p.name,
                "description": p.description,
                "source": p.source,
                "categories": p.categories,
                "domains": p.domains.len(),
            })
        })
        .collect()
}

fn suffix_hit(name: &str, suffix: &str) -> bool {
    name == suffix
        || (name.len() > suffix.len()
            && name.ends_with(suffix)
            && name.as_bytes()[name.len() - suffix.len() - 1] == b'.')
}

const HOST_ALIASES: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
    "0.0.0.0",
];

fn looks_ip(token: &str) -> bool {
    if token.matches('.').count() == 3 {
        return token.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false);
    }
    // IPv6 literal, including compressed forms such as `::1` and `::`.
    if token.contains(':') {
        return token
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.');
    }
    false
}

pub fn normalise(domain: &str) -> Option<String> {
    let mut d = domain.trim().to_ascii_lowercase();
    if d.is_empty()
        || d.starts_with('#')
        || d.starts_with('!')
        || d.starts_with('[')
        || d.starts_with('/')
    {
        return None;
    }
    if d.contains(' ') || d.contains('\t') {
        let parts: Vec<&str> = d.split_whitespace().collect();
        d = if parts.len() > 1 && looks_ip(parts[0]) {
            parts[1].to_string()
        } else {
            parts[0].to_string()
        };
    }
    d = d.trim_matches('.').to_string();
    for prefix in ["||", "*.", "address=/", "server=/", "0.0.0.0 ", "127.0.0.1 "] {
        if let Some(rest) = d.strip_prefix(prefix) {
            d = rest.to_string();
        }
    }
    d = d.trim_end_matches('^').trim_end_matches('/').to_string();
    d = d
        .split('$')
        .next()
        .unwrap_or("")
        .split('|')
        .next()
        .unwrap_or("")
        .trim_end_matches('^')
        .trim_end_matches('/')
        .trim_matches('.')
        .to_string();
    if d.is_empty()
        || d.len() > 253
        || d.contains('/')
        || d.contains('=')
        || d.contains('*')
        || d.contains("..")
        || !d.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-')
    {
        return None;
    }
    Some(d)
}

/// Validate and canonicalise a per-domain rule. Supported forms:
/// - plain domain (`example.com`) with suffix walk-up
/// - wildcard subdomains (`*.example.com`) matching subdomains only
/// - regex (`re:^ads\\d+\\.example\\.com$`) matched against the full name
pub fn normalise_domain_rule(raw: &str) -> Result<String, String> {
    let rule = raw.trim();
    if rule.is_empty() {
        return Err("domain rule must not be empty".into());
    }
    if rule.len() > 256 {
        return Err("domain rule is too long".into());
    }
    if let Some(expr) = rule.strip_prefix("re:") {
        let expr = expr.trim();
        if expr.is_empty() {
            return Err("regex rule must not be empty".into());
        }
        if expr.len() > 200 {
            return Err("regex rule is too long (max 200 chars)".into());
        }
        Regex::new(expr).map_err(|e| format!("invalid regex: {e}"))?;
        return Ok(format!("re:{expr}"));
    }
    if let Some(rest) = rule.strip_prefix("*.") {
        let domain = normalise(rest).ok_or_else(|| "invalid wildcard domain".to_string())?;
        return Ok(format!("*.{domain}"));
    }
    normalise(rule).ok_or_else(|| "invalid domain rule".to_string())
}

/// Match a hostname against a single canonical domain rule (plain domain with
/// suffix walk-up, wildcard subdomain `*.domain`, or `re:<regex>`). Used by
/// custom firewall rules in the DNS resolver and transparent proxy.
pub fn domain_rule_hit(domain: &str, rule: &str) -> bool {
    let Some(d) = normalise(domain) else {
        return false;
    };
    let r = rule.trim();
    if let Some(expr) = r.strip_prefix("re:") {
        return Regex::new(expr.trim()).map(|re| re.is_match(&d)).unwrap_or(false);
    }
    if let Some(rest) = r.strip_prefix("*.") {
        return normalise(rest)
            .map(|suffix| suffix_hit(&d, &format!("*.{suffix}")))
            .unwrap_or(false);
    }
    normalise(r).map(|rule_domain| suffix_hit(&d, &rule_domain)).unwrap_or(false)
}

/// Validate a rewrite target (single IPv4 or IPv6 address).
pub fn normalise_rewrite_target(raw: &str) -> Result<String, String> {
    let target = raw.trim();
    target
        .parse::<IpAddr>()
        .map(|ip| ip.to_string())
        .map_err(|_| "rewrite target must be an IPv4 or IPv6 address".to_string())
}

/// Canonical key for a rewrite rule: plain domain or `*.domain`.
pub fn normalise_rewrite_domain(raw: &str) -> Result<String, String> {
    let rule = raw.trim();
    if let Some(rest) = rule.strip_prefix("*.") {
        let domain = normalise(rest).ok_or_else(|| "invalid wildcard domain".to_string())?;
        return Ok(format!("*.{domain}"));
    }
    normalise(rule).ok_or_else(|| "invalid rewrite domain".to_string())
}

fn regex_match(regexes: &[Regex], name: &str) -> bool {
    regexes.iter().any(|r| r.is_match(name))
}

fn wildcard_match(suffixes: &[String], name: &str) -> bool {
    suffixes.iter().any(|suffix| {
        name.len() > suffix.len() + 1
            && name.ends_with(suffix)
            && name.as_bytes()[name.len() - suffix.len() - 1] == b'.'
    })
}

pub fn parse_list(text: &str, fmt: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    for raw in text.lines() {
        let raw = raw.trim();
        if raw.is_empty() || raw.starts_with('#') || raw.starts_with('!') || raw.starts_with('[') {
            continue;
        }
        let line = if fmt == "adblock" {
            raw
        } else {
            raw.split('#').next().unwrap_or(raw).trim()
        };
        if line.is_empty() || line.starts_with("@@") {
            continue;
        }
        let domain: Option<&str> = if fmt == "hosts" {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 && looks_ip(parts[0]) {
                Some(parts[1])
            } else if parts.len() == 1 {
                Some(parts[0])
            } else {
                None
            }
        } else if fmt == "adblock" {
            if let Some(rest) = line.strip_prefix("||") {
                rest.find('^').map(|i| &rest[..i])
            } else if line.contains('.') && !line.contains('|') {
                Some(line)
            } else {
                None
            }
        } else if fmt == "dnsmasq" {
            for prefix in ["server=/", "address=/"] {
                if let Some(rest) = line.strip_prefix(prefix) {
                    if let Some(i) = rest.find('/') {
                        return_domain(&mut out, &rest[..i]);
                    }
                }
            }
            None
        } else {
            Some(line)
        };
        if let Some(domain) = domain {
            if let Some(norm) = normalise(domain) {
                if !HOST_ALIASES.contains(&norm.as_str()) {
                    out.insert(norm);
                }
            }
        }
    }
    out
}

fn return_domain(out: &mut HashSet<String>, domain: &str) {
    if let Some(norm) = normalise(domain) {
        if !HOST_ALIASES.contains(&norm.as_str()) {
            out.insert(norm);
        }
    }
}

/// Parse a custom list without requiring the user to specify a format: detect
/// hosts files (`0.0.0.0 domain`), Adblock-style `||domain^`, wildcard
/// `*.domain` and plain domain lists. This makes preset and pasted URL lists
/// work regardless of source format.
pub fn parse_auto(text: &str) -> HashSet<String> {
    let mut hosts_like = 0usize;
    let mut adblock_like = 0usize;
    let mut plain_like = 0usize;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') || line.starts_with('[') {
            continue;
        }
        let clean = line.split('#').next().unwrap_or(line).trim();
        if clean.is_empty() {
            continue;
        }
        let parts: Vec<&str> = clean.split_whitespace().collect();
        if parts.len() >= 2 && looks_ip(parts[0]) {
            hosts_like += 1;
        } else if clean.starts_with("||") || clean.starts_with("@@") {
            adblock_like += 1;
        } else if clean.contains('.') && !clean.contains(' ') && !clean.contains('\t') {
            plain_like += 1;
        }
    }
    // Plain/wildcard lists parse correctly through the `domains` path; hosts
    // lists through `hosts`; Adblock-style lists through `adblock`. Unioning
    // the appropriate parsers handles mixed lists (e.g. comments + rules).
    let mut out = HashSet::new();
    if hosts_like > 0 {
        out.extend(parse_list(text, "hosts"));
    }
    if adblock_like > 0 || plain_like > 0 {
        out.extend(parse_list(text, "adblock"));
    }
    if out.is_empty() {
        out.extend(parse_list(text, "domains"));
    }
    out
}

fn walk_hit(name: &str, table: &HashSet<String>) -> bool {
    if table.is_empty() {
        return false;
    }
    if table.contains(name) {
        return true;
    }
    let parts: Vec<&str> = name.split('.').collect();
    for i in 1..parts.len() {
        if table.contains(&parts[i..].join(".")) {
            return true;
        }
    }
    false
}

#[derive(Default)]
struct Meta {
    count: usize,
    last_error: Option<String>,
    url: String,
}

struct Inner {
    categories: HashMap<String, HashSet<String>>,
    custom: HashMap<String, HashSet<String>>,
    meta: HashMap<String, Meta>,
    enabled_categories: HashSet<String>,
    enabled_custom: HashSet<String>,
    domain_block: HashSet<String>,
    domain_allow: HashSet<String>,
    block_wildcards: Vec<String>,
    allow_wildcards: Vec<String>,
    block_regex: Vec<Regex>,
    allow_regex: Vec<Regex>,
    rewrites_exact: BTreeMap<String, String>,
    rewrites_wildcard: Vec<(String, String)>,
    builtin: HashSet<String>,
}

pub struct BlocklistManager {
    cache_dir: PathBuf,
    inner: Mutex<Inner>,
}

impl BlocklistManager {
    pub fn new(cache_dir: impl Into<PathBuf>) -> Self {
        let cache_dir = cache_dir.into();
        let _ = std::fs::create_dir_all(&cache_dir);
        let inner = Inner {
            categories: HashMap::new(),
            custom: HashMap::new(),
            meta: HashMap::new(),
            enabled_categories: HashSet::new(),
            enabled_custom: HashSet::new(),
            domain_block: HashSet::new(),
            domain_allow: HashSet::new(),
            block_wildcards: Vec::new(),
            allow_wildcards: Vec::new(),
            block_regex: Vec::new(),
            allow_regex: Vec::new(),
            rewrites_exact: BTreeMap::new(),
            rewrites_wildcard: Vec::new(),
            builtin: BUILTIN.iter().map(|s| s.to_string()).collect(),
        };
        Self {
            cache_dir,
            inner: Mutex::new(inner),
        }
    }

    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    pub fn load_cache(&self) {
        let mut g = self.inner.lock().unwrap();
        for cat in CATEGORIES {
            let path = self.cache_dir.join(format!("{}.txt", cat.id));
            if let Ok(text) = std::fs::read_to_string(&path) {
                let domains = parse_list(&text, cat.format);
                let count = domains.len();
                g.categories.insert(cat.id.to_string(), domains);
                g.meta.insert(
                    cat.id.to_string(),
                    Meta {
                        count,
                        last_error: None,
                        url: cat.source.to_string(),
                    },
                );
            }
        }
        let mut custom_ids = Vec::new();
        if let Ok(entries) = std::fs::read_dir(&self.cache_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if let Some(rest) = name.strip_prefix("custom-") {
                    if let Some(id) = rest.strip_suffix(".txt") {
                        custom_ids.push(id.to_string());
                    }
                }
            }
        }
        for cid in custom_ids {
            let path = self.cache_dir.join(format!("custom-{cid}.txt"));
            if let Ok(text) = std::fs::read_to_string(&path) {
                let domains = parse_auto(&text);
                let count = domains.len();
                g.custom.insert(cid.clone(), domains);
                g.meta.entry(cid).or_default().count = count;
            }
        }
    }

    pub fn configure(
        &self,
        categories: &BTreeMap<String, bool>,
        custom: &[CustomList],
        domain_block: &[String],
        domain_allow: &[String],
        rewrites: &BTreeMap<String, String>,
    ) {
        let mut g = self.inner.lock().unwrap();
        g.enabled_categories = categories
            .iter()
            .filter(|(_, v)| **v)
            .map(|(k, _)| k.clone())
            .collect();
        g.enabled_custom = custom.iter().filter(|c| c.enabled).map(|c| c.id.clone()).collect();
        for entry in custom {
            let meta = g.meta.entry(entry.id.clone()).or_default();
            meta.url = entry.url.clone();
        }
        let compile = |rules: &[String]| -> (HashSet<String>, Vec<String>, Vec<Regex>) {
            let mut exact = HashSet::new();
            let mut wild = Vec::new();
            let mut regex = Vec::new();
            for raw in rules {
                match normalise_domain_rule(raw) {
                    Ok(rule) => {
                        if let Some(expr) = rule.strip_prefix("re:") {
                            if let Ok(r) = Regex::new(expr) {
                                regex.push(r);
                            }
                        } else if let Some(suffix) = rule.strip_prefix("*.") {
                            wild.push(suffix.to_string());
                        } else {
                            exact.insert(rule);
                        }
                    }
                    Err(_) => {
                        // Tolerate legacy/plain entries that normalise() used to
                        // accept; ignore anything malformed.
                        if let Some(d) = normalise(raw) {
                            exact.insert(d);
                        }
                    }
                }
            }
            (exact, wild, regex)
        };
        let (block, block_wild, block_re) = compile(domain_block);
        let (allow, allow_wild, allow_re) = compile(domain_allow);
        g.domain_block = block;
        g.block_wildcards = block_wild;
        g.block_regex = block_re;
        g.domain_allow = allow;
        g.allow_wildcards = allow_wild;
        g.allow_regex = allow_re;
        g.rewrites_exact.clear();
        g.rewrites_wildcard.clear();
        for (domain, target) in rewrites {
            let Ok(key) = normalise_rewrite_domain(domain) else { continue };
            let Ok(ip) = normalise_rewrite_target(target) else { continue };
            if let Some(suffix) = key.strip_prefix("*.") {
                g.rewrites_wildcard.push((suffix.to_string(), ip));
            } else {
                g.rewrites_exact.insert(key, ip);
            }
        }
        // Longest suffix first so `*.sub.example.com` wins over `*.example.com`.
        g.rewrites_wildcard
            .sort_by(|a, b| b.0.len().cmp(&a.0.len()).then(a.0.cmp(&b.0)));
    }

    /// Local DNS rewrite target for `name` (exact/parent domain or wildcard).
    pub fn rewrite_target(&self, name: &str) -> Option<String> {
        let d = normalise(name)?;
        let g = self.inner.lock().unwrap();
        if g.rewrites_exact.is_empty() && g.rewrites_wildcard.is_empty() {
            return None;
        }
        if let Some(ip) = g.rewrites_exact.get(&d) {
            return Some(ip.clone());
        }
        let parts: Vec<&str> = d.split('.').collect();
        for i in 1..parts.len() {
            let candidate = parts[i..].join(".");
            if let Some(ip) = g.rewrites_exact.get(&candidate) {
                return Some(ip.clone());
            }
        }
        for (suffix, ip) in &g.rewrites_wildcard {
            if d.len() > suffix.len() + 1
                && d.ends_with(suffix)
                && d.as_bytes()[d.len() - suffix.len() - 1] == b'.'
            {
                return Some(ip.clone());
            }
        }
        None
    }

    pub fn set_enabled(&self, id: &str, enabled: bool) {
        let mut g = self.inner.lock().unwrap();
        if CATEGORIES.iter().any(|c| c.id == id) {
            if enabled {
                g.enabled_categories.insert(id.to_string());
            } else {
                g.enabled_categories.remove(id);
            }
        } else if enabled {
            g.enabled_custom.insert(id.to_string());
        } else {
            g.enabled_custom.remove(id);
        }
    }

    pub fn category_count(&self, id: &str) -> usize {
        let g = self.inner.lock().unwrap();
        g.meta
            .get(id)
            .map(|m| m.count)
            .or_else(|| g.categories.get(id).map(|s| s.len()))
            .unwrap_or(0)
    }

    pub fn custom_count(&self, id: &str) -> usize {
        let g = self.inner.lock().unwrap();
        g.meta
            .get(id)
            .map(|m| m.count)
            .or_else(|| g.custom.get(id).map(|s| s.len()))
            .unwrap_or(0)
    }

    pub fn refresh_category(&self, cat_id: &str) -> Result<Value, String> {
        let cat = CATEGORIES
            .iter()
            .find(|c| c.id == cat_id)
            .ok_or_else(|| format!("unknown category: {cat_id}"))?;
        let mut result = json!({"id": cat_id, "count": 0, "last_error": null});
        match http_client::fetch(cat.source, "rethinkd/0.2", Duration::from_secs(25), 32 * 1024 * 1024) {
            Ok(raw) => {
                let text = String::from_utf8_lossy(&raw).to_string();
                let domains = parse_list(&text, cat.format);
                let _ = std::fs::write(self.cache_dir.join(format!("{cat_id}.txt")), &text);
                let mut g = self.inner.lock().unwrap();
                g.meta.insert(
                    cat_id.to_string(),
                    Meta {
                        count: domains.len(),
                        last_error: None,
                        url: cat.source.to_string(),
                    },
                );
                g.categories.insert(cat_id.to_string(), domains.clone());
                result["count"] = json!(domains.len());
            }
            Err(err) => {
                let mut g = self.inner.lock().unwrap();
                let meta = g.meta.entry(cat_id.to_string()).or_default();
                meta.url = cat.source.to_string();
                meta.last_error = Some(err.clone());
                result["last_error"] = json!(err);
                result["count"] = json!(meta.count);
            }
        }
        Ok(result)
    }

    pub fn refresh_custom(&self, cid: &str, url: &str) -> Value {
        let mut result = json!({"id": cid, "count": 0, "last_error": null});
        match http_client::fetch(url, "rethinkd/0.2", Duration::from_secs(25), 32 * 1024 * 1024) {
            Ok(raw) => {
                let text = String::from_utf8_lossy(&raw).to_string();
                let domains = parse_auto(&text);
                let _ = std::fs::write(self.cache_dir.join(format!("custom-{cid}.txt")), &text);
                let mut g = self.inner.lock().unwrap();
                g.meta.insert(
                    cid.to_string(),
                    Meta {
                        count: domains.len(),
                        last_error: None,
                        url: url.to_string(),
                    },
                );
                g.custom.insert(cid.to_string(), domains.clone());
                result["count"] = json!(domains.len());
            }
            Err(err) => {
                let mut g = self.inner.lock().unwrap();
                let meta = g.meta.entry(cid.to_string()).or_default();
                meta.url = url.to_string();
                meta.last_error = Some(err.clone());
                result["last_error"] = json!(err);
                result["count"] = json!(meta.count);
            }
        }
        result
    }

    pub fn remove_custom(&self, cid: &str) {
        {
            let mut g = self.inner.lock().unwrap();
            g.custom.remove(cid);
            g.meta.remove(cid);
            g.enabled_custom.remove(cid);
        }
        let _ = std::fs::remove_file(self.cache_dir.join(format!("custom-{cid}.txt")));
    }

    fn allowed(g: &Inner, d: &str) -> bool {
        walk_hit(d, &g.domain_allow)
            || wildcard_match(&g.allow_wildcards, d)
            || regex_match(&g.allow_regex, d)
    }

    fn global_reason(g: &Inner, d: &str) -> Option<String> {
        if walk_hit(d, &g.domain_block)
            || wildcard_match(&g.block_wildcards, d)
            || regex_match(&g.block_regex, d)
        {
            return Some("domain:block".into());
        }
        if walk_hit(d, &g.builtin) {
            return Some("builtin".into());
        }
        for cid in &g.enabled_categories {
            if let Some(set) = g.categories.get(cid) {
                if walk_hit(d, set) {
                    return Some(format!("category:{cid}"));
                }
            }
        }
        for cid in &g.enabled_custom {
            if let Some(set) = g.custom.get(cid) {
                if walk_hit(d, set) {
                    let url = g.meta.get(cid).map(|m| m.url.clone()).unwrap_or_else(|| cid.clone());
                    return Some(format!("custom:{url}"));
                }
            }
        }
        None
    }

    pub fn check(&self, name: &str) -> Option<String> {
        let d = normalise(name)?;
        let g = self.inner.lock().unwrap();
        if Self::allowed(&g, &d) {
            return None;
        }
        Self::global_reason(&g, &d)
    }

    /// True when the domain matches a global allow rule (allow rules always
    /// win over blocklists and firewall block rules).
    pub fn is_allowed(&self, name: &str) -> bool {
        let Some(d) = normalise(name) else {
            return false;
        };
        let g = self.inner.lock().unwrap();
        Self::allowed(&g, &d)
    }

    /// Per-application DNS decision.
    ///
    /// Global allow rules always win (so "Unblock" works for every app).
    /// When `dns_bypass` is set the app skips all DNS filtering. Otherwise the
    /// app is subject to global blocklists *and* its optional per-app privacy
    /// preset (whose categories are enforced even when disabled globally).
    pub fn check_for_app(
        &self,
        name: &str,
        preset: Option<&str>,
        dns_bypass: bool,
    ) -> Option<String> {
        let d = normalise(name)?;
        let g = self.inner.lock().unwrap();
        if Self::allowed(&g, &d) {
            return None;
        }
        if dns_bypass {
            return None;
        }
        if let Some(reason) = Self::global_reason(&g, &d) {
            return Some(reason);
        }
        let preset = preset.and_then(app_preset)?;
        for domain in preset.domains {
            if suffix_hit(&d, domain) {
                return Some(format!("preset:{}", preset.id));
            }
        }
        for cid in preset.categories {
            if let Some(set) = g.categories.get(*cid) {
                if walk_hit(&d, set) {
                    return Some(format!("preset:{}:category:{cid}", preset.id));
                }
            }
        }
        None
    }

    pub fn stats(&self) -> Value {
        let g = self.inner.lock().unwrap();
        let mut categories = Vec::new();
        for cat in CATEGORIES {
            let meta = g.meta.get(cat.id);
            let count = meta
                .map(|m| m.count)
                .unwrap_or_else(|| g.categories.get(cat.id).map(|s| s.len()).unwrap_or(0));
            categories.push(json!({
                "id": cat.id, "name": cat.name, "description": cat.description,
                "source": cat.source,
                "enabled": g.enabled_categories.contains(cat.id),
                "domains": count,
                "last_error": meta.and_then(|m| m.last_error.clone()),
                "builtin": true
            }));
        }
        let mut custom_ids: Vec<String> = g.custom.keys().chain(g.enabled_custom.iter()).cloned().collect();
        custom_ids.sort();
        custom_ids.dedup();
        // Presets are matched against configured custom list URLs so the UI
        // can show an Added state even after reloading the app or daemon.
        let mut custom_by_url: HashMap<String, (String, bool, bool)> = HashMap::new();
        for cid in &custom_ids {
            if let Some(meta) = g.meta.get(cid) {
                let enabled = g.enabled_custom.contains(cid);
                let downloaded = g.custom.contains_key(cid);
                if !meta.url.is_empty() {
                    custom_by_url.insert(meta.url.clone(), (cid.clone(), enabled, downloaded));
                }
            }
        }
        let custom: Vec<Value> = custom_ids
            .iter()
            .map(|cid| {
                let meta = g.meta.get(cid);
                let url = meta.map(|m| m.url.clone()).unwrap_or_default();
                let preset_name = PRESETS
                    .iter()
                    .find(|p| p.url == url)
                    .map(|p| p.name);
                json!({
                    "id": cid,
                    "name": preset_name,
                    "url": url,
                    "enabled": g.enabled_custom.contains(cid),
                    "domains": meta.map(|m| m.count).unwrap_or_else(|| g.custom.get(cid).map(|s| s.len()).unwrap_or(0)),
                    "last_error": meta.and_then(|m| m.last_error.clone())
                })
            })
            .collect();
        let presets: Vec<Value> = PRESETS
            .iter()
            .map(|p| {
                let entry = custom_by_url.get(p.url);
                json!({
                    "id": p.id,
                    "name": p.name,
                    "description": p.description,
                    "url": p.url,
                    "added": entry.is_some(),
                    "custom_id": entry.map(|e| e.0.clone()),
                    "enabled": entry.map(|e| e.1).unwrap_or(false),
                    "domains": entry
                        .and_then(|e| g.meta.get(&e.0))
                        .map(|m| m.count)
                        .unwrap_or(0),
                    "downloaded": entry.map(|e| e.2).unwrap_or(false)
                })
            })
            .collect();
        let mut total = g.builtin.len();
        for cid in &g.enabled_categories {
            total += g.categories.get(cid).map(|s| s.len()).unwrap_or(0);
        }
        for cid in &g.enabled_custom {
            total += g.custom.get(cid).map(|s| s.len()).unwrap_or(0);
        }
        json!({
            "categories": categories,
            "custom": custom,
            "presets": presets,
            "totals": {
                "domains": total,
                "enabled": g.enabled_categories.len() + g.enabled_custom.len() + 1
            }
        })
    }
}
