//! Root firewall: per-app filter, DNS hijack and proxy redirect via iptables.
//!
//! All rules live in three dedicated chains (`RETHINK_APPS`, `RETHINK_DNS`,
//! `RETHINK_PROXY`) jumped to from `OUTPUT`. Rule generation is pure and
//! unit-testable without root; dry-run mode never executes iptables.

use crate::config::ConfigStore;
use crate::util::{euid, has_capability};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

pub const CHAIN_APPS: &str = "RETHINK_APPS";
pub const CHAIN_DNS: &str = "RETHINK_DNS";
pub const CHAIN_PROXY: &str = "RETHINK_PROXY";
pub const JUMP_COMMENT: &str = "rethink-root";

/// Returned when a real (non-dry-run) apply is attempted away from Linux.
pub const NON_LINUX_FIREWALL: &str =
    "kernel firewall (iptables) is only supported on Linux; DNS filtering still works";

pub const PRIVATE_V4: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "127.0.0.0/8",
    "224.0.0.0/4",
];
pub const PRIVATE_V6: &[&str] = &["fc00::/7", "fe80::/10", "::1/128", "ff00::/8"];
/// Tailscale/CGNAT and Tailscale MagicDNS ranges. These are private overlay
/// destinations (and `100.100.100.100` is MagicDNS) and must never be captured
/// by the DNS hijack, transparent proxy, or app firewall policy.
pub const TAILSCALE_V4: &[&str] = &["100.64.0.0/10", "100.100.100.100/32"];
pub const TAILSCALE_V6: &[&str] = &["fd7a:115c:a1e0::/48"];

/// Rules that exempt the Tailscale interface and overlay address ranges.
/// Returned as plain iptables argv fragments so every chain can reuse them.
fn tailscale_exempt_rules(family: u8) -> Vec<Vec<String>> {
    let mut rules = vec![vec!["-o".into(), "tailscale0".into(), "-j".into(), "RETURN".into()]];
    let nets = if family == 6 { TAILSCALE_V6 } else { TAILSCALE_V4 };
    for net in nets {
        rules.push(vec!["-d".into(), (*net).into(), "-j".into(), "RETURN".into()]);
    }
    rules
}

/// Kernel forwarding switches Tailscale needs when this machine forwards
/// traffic for a tailnet subnet router / exit node (or reaches a private
/// subnet through Tailscale). Setting them requires root/CAP_NET_ADMIN; the
/// `.deb` also persists them in `/etc/sysctl.d/99-bahurupa-tailscale.conf`.
pub const TAILSCALE_FORWARDING_SYSCTLS: &[&str] = &[
    "/proc/sys/net/ipv4/ip_forward",
    "/proc/sys/net/ipv6/conf/all/forwarding",
];

/// Best-effort enable of IPv4/IPv6 forwarding for Tailscale private-network
/// reachability. Idempotent; returns an error with root guidance if the
/// process lacks permission to change a sysctl.
pub fn ensure_tailscale_forwarding() -> Result<(), String> {
    let mut errors = Vec::new();
    for path in TAILSCALE_FORWARDING_SYSCTLS {
        match std::fs::read_to_string(path) {
            Ok(v) if v.trim() == "1" => {}
            Ok(_) => {
                if let Err(err) = std::fs::write(path, "1\n") {
                    errors.push(format!("{path}: {err}"));
                }
            }
            Err(err) => errors.push(format!("{path}: {err}")),
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{} (run as root: sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1)",
            errors.join("; ")
        ))
    }
}

pub fn app_rules(policy: &str, apps: &BTreeMap<String, String>, exempt_uid: u32) -> Vec<Vec<String>> {
    app_rules_full(policy, apps, exempt_uid, &[], false, 4)
}

/// Complete filter-chain rules: own-UID exemption, optional QUIC block and IP
/// denylist drops, then per-app allow/block policy. CIDRs are filtered by
/// address family so ip6tables never receives an IPv4 destination (and vice
/// versa).
pub fn app_rules_full(
    policy: &str,
    apps: &BTreeMap<String, String>,
    exempt_uid: u32,
    ip_denylist: &[String],
    block_quic: bool,
    family: u8,
) -> Vec<Vec<String>> {
    app_rules_with_bypass(policy, apps, exempt_uid, &[], ip_denylist, block_quic, family)
}

/// Like [`app_rules_full`] plus per-app firewall bypass UIDs. Bypassed UIDs
/// return before QUIC/IP/policy drops so a whitelisted app is never caught by
/// default-deny policy or global filters.
#[allow(clippy::too_many_arguments)]
pub fn app_rules_with_bypass(
    policy: &str,
    apps: &BTreeMap<String, String>,
    exempt_uid: u32,
    exempt_uids: &[u32],
    ip_denylist: &[String],
    block_quic: bool,
    family: u8,
) -> Vec<Vec<String>> {
    app_rules_with_firewall_rules(
        policy,
        apps,
        exempt_uid,
        exempt_uids,
        ip_denylist,
        block_quic,
        &[],
        family,
    )
}

fn push_args(rule: &mut Vec<String>, args: &[&str]) {
    for arg in args {
        rule.push((*arg).to_string());
    }
}

/// Append user-defined firewall rules for one action (`allow` first, then
/// `block`). Only rules with network criteria (IP/CIDR, port or protocol) are
/// emitted; domain-only rules are enforced in DNS and the proxy. Each rule
/// carries a `rethink-rule:<id>` comment so packet counters can be attributed
/// back to the rule for the UI.
fn append_firewall_rule_group(
    rules: &mut Vec<Vec<String>>,
    all: &[crate::config::FirewallRule],
    action: &str,
    family: u8,
) {
    let target = if action == "allow" { "RETURN" } else { "DROP" };
    for rule in all {
        if !rule.enabled || rule.action != action || !rule.has_network_criteria() {
            continue;
        }
        let dests: Vec<Option<String>> = if rule.ips.is_empty() {
            vec![None]
        } else {
            let matched: Vec<String> = rule
                .ips
                .iter()
                .filter_map(|c| normalize_cidr(c))
                .filter(|(f, _)| *f == family)
                .map(|(_, cidr)| cidr)
                .collect();
            if matched.is_empty() {
                continue;
            }
            matched.into_iter().map(Some).collect()
        };
        let protos: Vec<Option<&str>> = if rule.ports.is_empty() {
            if rule.protocol == "any" {
                vec![None]
            } else {
                vec![Some(rule.protocol.as_str())]
            }
        } else if rule.protocol == "tcp" {
            vec![Some("tcp")]
        } else if rule.protocol == "udp" {
            vec![Some("udp")]
        } else {
            vec![Some("tcp"), Some("udp")]
        };
        let ports: Vec<Option<u16>> = if rule.ports.is_empty() {
            vec![None]
        } else {
            rule.ports.iter().map(|p| Some(*p)).collect()
        };
        let owners: Vec<Option<u32>> = if rule.app_uids.is_empty() {
            vec![None]
        } else {
            rule.app_uids.iter().map(|u| Some(*u)).collect()
        };
        for dest in &dests {
            for proto in &protos {
                for port in &ports {
                    if port.is_some() && proto.is_none() {
                        continue;
                    }
                    for owner in &owners {
                        let mut r = vec![
                            "-m".into(), "comment".into(), "--comment".into(),
                            format!("rethink-rule:{}", rule.id),
                        ];
                        if let Some(uid) = owner {
                            let uid_text = uid.to_string();
                            push_args(&mut r, &["-m", "owner", "--uid-owner", &uid_text]);
                        }
                        if let Some(cidr) = dest {
                            push_args(&mut r, &["-d", cidr]);
                        }
                        if let Some(p) = proto {
                            push_args(&mut r, &["-p", p]);
                        }
                        if let Some(port) = port {
                            let port_text = port.to_string();
                            push_args(&mut r, &["--dport", &port_text]);
                        }
                        push_args(&mut r, &["-j", target]);
                        rules.push(r);
                    }
                }
            }
        }
    }
}

/// Complete filter-chain rules including user-defined firewall rules.
#[allow(clippy::too_many_arguments)]
pub fn app_rules_with_firewall_rules(
    policy: &str,
    apps: &BTreeMap<String, String>,
    exempt_uid: u32,
    exempt_uids: &[u32],
    ip_denylist: &[String],
    block_quic: bool,
    firewall_rules: &[crate::config::FirewallRule],
    family: u8,
) -> Vec<Vec<String>> {
    let mut rules: Vec<Vec<String>> = vec![vec![
        "-m".into(), "comment".into(), "--comment".into(), "rethink-exempt".into(),
        "-m".into(), "owner".into(), "--uid-owner".into(), exempt_uid.to_string(),
        "-j".into(), "RETURN".into(),
    ]];
    let mut seen = HashSet::new();
    for uid in exempt_uids {
        if *uid != exempt_uid && seen.insert(*uid) {
            rules.push(vec![
                "-m".into(), "comment".into(), "--comment".into(), "rethink-app-bypass".into(),
                "-m".into(), "owner".into(), "--uid-owner".into(), uid.to_string(),
                "-j".into(), "RETURN".into(),
            ]);
        }
    }
    // Tailscale overlay traffic (tailscale0, CGNAT/ULA peers and MagicDNS)
    // bypasses app firewall policy so local/private tailnet routes stay
    // reachable even under block-list policy or QUIC blocking.
    rules.extend(tailscale_exempt_rules(family));
    // User allow rules take precedence over user block rules and global
    // filters; block rules run before the global QUIC/IP denylist and the
    // default app policy.
    append_firewall_rule_group(&mut rules, firewall_rules, "allow", family);
    append_firewall_rule_group(&mut rules, firewall_rules, "block", family);
    if block_quic {
        rules.push(vec![
            "-m".into(), "comment".into(), "--comment".into(), "rethink-quic".into(),
            "-p".into(), "udp".into(), "--dport".into(), "443".into(),
            "-j".into(), "DROP".into(),
        ]);
    }
    for cidr in ip_denylist {
        if let Some((f, normalized)) = normalize_cidr(cidr) {
            if f == family {
                rules.push(vec![
                    "-m".into(), "comment".into(), "--comment".into(), format!("rethink-ip-block:{normalized}"),
                    "-d".into(), normalized,
                    "-j".into(), "DROP".into(),
                ]);
            }
        }
    }
    if policy == "block" {
        for (uid, action) in apps {
            if action == "allow" {
                rules.push(vec![
                    "-m".into(), "comment".into(), "--comment".into(), format!("rethink-app:{uid}"),
                    "-m".into(), "owner".into(), "--uid-owner".into(), uid.clone(),
                    "-j".into(), "RETURN".into(),
                ]);
            }
        }
        rules.push(vec![
            "-m".into(), "comment".into(), "--comment".into(), "rethink-default".into(),
            "-j".into(), "DROP".into(),
        ]);
    } else {
        for (uid, action) in apps {
            if action == "block" {
                rules.push(vec![
                    "-m".into(), "comment".into(), "--comment".into(), format!("rethink-app:{uid}"),
                    "-m".into(), "owner".into(), "--uid-owner".into(), uid.clone(),
                    "-j".into(), "DROP".into(),
                ]);
            }
        }
    }
    rules
}

fn loopback(family: u8) -> &'static str {
    if family == 6 { "::1/128" } else { "127.0.0.0/8" }
}

pub fn dns_rules(port: u16, exempt_uid: u32, family: u8) -> Vec<Vec<String>> {
    dns_rules_with_bypass(port, exempt_uid, &[], family)
}

/// Port-53 redirect rules with additional per-app bypass UIDs that keep their
/// own plain/DoH DNS path (for example an app with its own encrypted resolver).
pub fn dns_rules_with_bypass(
    port: u16,
    exempt_uid: u32,
    exempt_uids: &[u32],
    family: u8,
) -> Vec<Vec<String>> {
    let mut rules = vec![vec![
        "-m".into(), "owner".into(), "--uid-owner".into(), exempt_uid.to_string(),
        "-j".into(), "RETURN".into(),
    ]];
    let mut seen = HashSet::new();
    for uid in exempt_uids {
        if *uid != exempt_uid && seen.insert(*uid) {
            rules.push(vec![
                "-m".into(), "owner".into(), "--uid-owner".into(), uid.to_string(),
                "-j".into(), "RETURN".into(),
            ]);
        }
    }
    rules.push(vec!["-d".into(), loopback(family).into(), "-j".into(), "RETURN".into()]);
    // Tailscale MagicDNS (100.100.100.100 / fd7a:115c:a1e0::53) and tailnet
    // peers must not be hijacked to the local DNS listener.
    rules.extend(tailscale_exempt_rules(family));
    rules.push(vec![
        "-p".into(), "udp".into(), "--dport".into(), "53".into(),
        "-j".into(), "REDIRECT".into(), "--to-ports".into(), port.to_string(),
    ]);
    rules.push(vec![
        "-p".into(), "tcp".into(), "--dport".into(), "53".into(),
        "-j".into(), "REDIRECT".into(), "--to-ports".into(), port.to_string(),
    ]);
    rules
}

/// Validate an IPv4/IPv6 CIDR (or bare IP, treated as /32 or /128).
pub fn normalize_cidr(raw: &str) -> Option<(u8, String)> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let (addr_part, prefix_part) = match raw.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (raw, None),
    };
    let addr = addr_part.parse::<std::net::IpAddr>().ok()?;
    let family = if addr.is_ipv6() { 6 } else { 4 };
    let max = if family == 6 { 128 } else { 32 };
    let prefix = match prefix_part {
        Some(p) => p.parse::<u8>().ok().filter(|n| *n <= max)?,
        None => max,
    };
    Some((family, format!("{addr}/{prefix}")))
}

pub fn proxy_rules(
    port: u16,
    exempt_uid: u32,
    bypass_lan: bool,
    exempt_cidrs: &[String],
    exempt_uids: &[u32],
    family: u8,
) -> Vec<Vec<String>> {
    let mut rules: Vec<Vec<String>> = vec![vec![
        "-m".into(),
        "owner".into(),
        "--uid-owner".into(),
        exempt_uid.to_string(),
        "-j".into(),
        "RETURN".into(),
    ]];
    for uid in exempt_uids {
        if *uid != exempt_uid && !rules.iter().any(|r| r.iter().any(|x| x == &uid.to_string())) {
            rules.push(vec![
                "-m".into(),
                "owner".into(),
                "--uid-owner".into(),
                uid.to_string(),
                "-j".into(),
                "RETURN".into(),
            ]);
        }
    }
    rules.push(vec!["-o".into(), "lo".into(), "-j".into(), "RETURN".into()]);
    // Tailnet traffic is private and must always stay direct, even if the
    // user disables bypass_lan or tailscale0 is a default route via an exit
    // node. The interface return avoids redirecting tailscaled's own sockets.
    rules.extend(tailscale_exempt_rules(family));
    if bypass_lan {
        for net in if family == 6 { PRIVATE_V6 } else { PRIVATE_V4 } {
            rules.push(vec!["-d".into(), (*net).into(), "-j".into(), "RETURN".into()]);
        }
    }
    for cidr in exempt_cidrs {
        if let Some((f, normalized)) = normalize_cidr(cidr) {
            if f == family {
                rules.push(vec!["-d".into(), normalized, "-j".into(), "RETURN".into()]);
            }
        }
    }
    rules.push(vec![
        "-p".into(), "tcp".into(), "-j".into(), "REDIRECT".into(),
        "--to-ports".into(), port.to_string(),
    ]);
    rules
}

pub fn family_of(binary: &str) -> u8 {
    if Path::new(binary)
        .file_name()
        .map(|n| n.to_string_lossy().starts_with("ip6"))
        .unwrap_or(false)
    {
        6
    } else {
        4
    }
}

pub fn listen_port(listen: &[String], default: u16) -> u16 {
    for endpoint in listen {
        if let Some((_, p)) = endpoint.rsplit_once(':') {
            if let Ok(port) = p.parse::<u16>() {
                return port;
            }
        }
    }
    default
}

fn find_binary(name: &str) -> String {
    let exe = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    if let Some(path) = std::env::var_os("PATH") {
        // `split_paths` handles `:` on Unix and `;` on Windows.
        for dir in std::env::split_paths(&path) {
            let p = dir.join(&exe);
            if p.exists() {
                return p.to_string_lossy().to_string();
            }
        }
    }
    if cfg!(unix) {
        for dir in ["/usr/sbin", "/sbin", "/usr/bin", "/bin"] {
            let p = Path::new(dir).join(&exe);
            if p.exists() {
                return p.to_string_lossy().to_string();
            }
        }
    }
    name.to_string()
}

pub fn uid_guess(uid: u32) -> String {
    if let Ok(text) = std::fs::read_to_string("/etc/passwd") {
        for line in text.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() > 2 && parts[2] == uid.to_string() {
                return parts[0].to_string();
            }
        }
    }
    format!("uid {uid}")
}

#[derive(Clone, Debug)]
struct DesktopApp {
    uid: u32,
    name: String,
    exec: String,
    exe_names: Vec<String>,
}

#[derive(Default)]
struct AppEntry {
    uid: u32,
    name: String,
    exe: String,
    processes: u64,
    conns: u64,
    running: bool,
    installed: bool,
}

fn split_exec_tokens(exec: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in exec.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            escaped = true;
            continue;
        }
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => cur.push(ch),
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch.is_whitespace() => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            None => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn executable_basename(token: &str) -> Option<String> {
    let t = token.trim().trim_matches('"').trim_matches('\'');
    if t.is_empty() || t.starts_with('-') || t.starts_with('%') || t.starts_with('$') {
        return None;
    }
    if t.contains('=') && !t.contains('/') {
        return None;
    }
    let base = t.rsplit('/').next().unwrap_or(t);
    let base = base.trim_end_matches(|c| c == ';' || c == ',');
    if base.is_empty() {
        return None;
    }
    let lower = base.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "env" | "sh" | "bash" | "exec" | "run" | "flatpak" | "snap" | "true" | "false"
    ) {
        return None;
    }
    Some(lower)
}

/// Extract executable names from a `.desktop` `Exec=`/`TryExec=` line.
fn desktop_exec_candidates(exec: &str) -> Vec<String> {
    let tokens = split_exec_tokens(exec);
    let mut out: Vec<String> = Vec::new();
    let mut wrapped = false;
    for tok in tokens {
        if tok.starts_with('%') || tok.starts_with('-') {
            continue;
        }
        let lower = tok.to_ascii_lowercase();
        let base = lower.rsplit('/').next().unwrap_or(&lower);
        if base == "env" || base == "exec" {
            continue;
        }
        if tok.contains('=') && !tok.contains('/') {
            continue;
        }
        if base == "flatpak" || base == "snap" {
            wrapped = true;
            continue;
        }
        if wrapped && (base == "run" || base == "launch") {
            continue;
        }
        if let Some(name) = executable_basename(&tok) {
            if !out.iter().any(|e| e == &name) {
                out.push(name);
            }
            if !wrapped {
                break;
            }
            if out.len() >= 2 {
                break;
            }
        }
    }
    out
}

fn parse_desktop_entry(uid: u32, text: &str) -> Option<DesktopApp> {
    let mut saw_entry = false;
    let mut name = String::new();
    let mut exec = String::new();
    let mut try_exec = String::new();
    let mut kind = String::new();
    let mut no_display = false;
    let mut hidden = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            if saw_entry {
                break;
            }
            if line == "[Desktop Entry]" {
                saw_entry = true;
                continue;
            }
            break;
        }
        if !saw_entry {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "Name" if name.is_empty() => name = value.to_string(),
            "Exec" => exec = value.to_string(),
            "TryExec" => try_exec = value.to_string(),
            "Type" => kind = value.to_string(),
            "NoDisplay" => no_display = value.eq_ignore_ascii_case("true"),
            "Hidden" => hidden = value.eq_ignore_ascii_case("true"),
            _ => {}
        }
    }
    if name.is_empty() || no_display || hidden {
        return None;
    }
    if !kind.is_empty() && kind != "Application" {
        return None;
    }
    let mut exe_names = desktop_exec_candidates(&exec);
    for candidate in desktop_exec_candidates(&try_exec) {
        if !exe_names.iter().any(|e| e == &candidate) {
            exe_names.push(candidate);
        }
    }
    if exe_names.is_empty() && try_exec.trim().is_empty() {
        return None;
    }
    Some(DesktopApp {
        uid,
        name,
        exec: if exec.is_empty() { try_exec } else { exec },
        exe_names,
    })
}

fn desktop_installed(uid: u32) -> Vec<DesktopApp> {
    let mut out: HashMap<String, DesktopApp> = HashMap::new();
    let mut dirs: Vec<(PathBuf, u32)> = Vec::new();
    let mut regular: Vec<(u32, PathBuf)> = Vec::new();
    if let Ok(text) = std::fs::read_to_string("/etc/passwd") {
        for line in text.lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() < 7 {
                continue;
            }
            let Ok(user_uid) = parts[2].parse::<u32>() else {
                continue;
            };
            if user_uid < 1000 || user_uid == 65534 || user_uid == 0 {
                continue;
            }
            let home = PathBuf::from(parts[5]);
            if !home.as_os_str().is_empty() {
                regular.push((user_uid, home));
            }
        }
    }
    if regular.is_empty() {
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                regular.push((uid, PathBuf::from(home)));
            }
        }
    }
    for dir in [
        PathBuf::from("/usr/share/applications"),
        PathBuf::from("/usr/local/share/applications"),
        PathBuf::from("/var/lib/flatpak/exports/share/applications"),
        PathBuf::from("/var/lib/snapd/desktop/applications"),
    ] {
        dirs.push((dir, uid));
    }
    for (user_uid, home) in &regular {
        dirs.push((home.join(".local/share/applications"), *user_uid));
        dirs.push((
            home.join(".local/share/flatpak/exports/share/applications"),
            *user_uid,
        ));
    }
    for (dir, owner) in dirs {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("desktop"))
            .collect();
        files.sort();
        for path in files {
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            if let Some(app) = parse_desktop_entry(owner, &text) {
                // Later directories (user overrides) replace earlier entries
                // with the same display name for the same UID.
                let key = format!("{}:{}", app.uid, app.name.to_ascii_lowercase());
                out.insert(key, app);
            }
        }
    }
    out.into_values().collect()
}

fn desktop_match_score(d: &DesktopApp, comm: &str, exe_base: &str, exe_stem: &str) -> u8 {
    let comm = comm.to_ascii_lowercase();
    let exe_base = exe_base.to_ascii_lowercase();
    let exe_stem = exe_stem.to_ascii_lowercase();
    let mut score = 0u8;
    for candidate in &d.exe_names {
        if candidate == &exe_base || candidate == &comm {
            score = score.max(4);
        } else if candidate.split(['-', '.']).next() == Some(comm.as_str())
            || candidate.split(['-', '.']).next() == Some(exe_stem.as_str())
        {
            score = score.max(3);
        } else if candidate.rsplit('.').next() == Some(comm.as_str()) {
            // Flatpak/Snap desktop IDs like org.mozilla.firefox.
            score = score.max(3);
        }
    }
    let name_lower = d.name.to_ascii_lowercase();
    let name_words: Vec<&str> = name_lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    if comm.len() >= 3 && name_words.iter().any(|w| *w == comm) {
        score = score.max(3);
    }
    if comm.len() >= 4 && name_lower.starts_with(&comm) {
        score = score.max(2);
    }
    if exe_stem.len() >= 4 && name_words.iter().any(|w| *w == exe_stem) {
        score = score.max(2);
    }
    score
}

fn socket_inodes() -> HashSet<String> {
    let mut set = HashSet::new();
    for table in ["tcp", "tcp6", "udp", "udp6"] {
        let Ok(text) = std::fs::read_to_string(format!("/proc/net/{table}")) else {
            continue;
        };
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 10 && cols[9] != "0" {
                set.insert(cols[9].to_string());
            }
        }
    }
    set
}

fn process_socket_count(pid: u32, inet: &HashSet<String>) -> u64 {
    let Ok(entries) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return 0;
    };
    let mut n = 0u64;
    for entry in entries.flatten() {
        let Ok(target) = std::fs::read_link(entry.path()) else {
            continue;
        };
        let text = target.to_string_lossy();
        let Some(inode) = text
            .strip_prefix("socket:[")
            .and_then(|v| v.strip_suffix(']'))
        else {
            continue;
        };
        if inet.is_empty() || inet.contains(inode) {
            n += 1;
        }
    }
    n
}

pub fn discover_apps(policy: &str, explicit: &BTreeMap<String, String>) -> Vec<Value> {
    struct ProcInfo {
        pid: u32,
        uid: u32,
        comm: String,
        exe: String,
    }
    let mut procs: Vec<ProcInfo> = Vec::new();
    let mut uid_counts: HashMap<u32, u32> = HashMap::new();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let Ok(pid) = name.parse::<u32>() else { continue };
            let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
                continue;
            };
            let mut comm = String::new();
            let mut uid: Option<u32> = None;
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Name:") {
                    comm = rest.trim().to_string();
                } else if let Some(rest) = line.strip_prefix("Uid:") {
                    uid = rest.split_whitespace().next().and_then(|v| v.parse().ok());
                }
                if uid.is_some() && !comm.is_empty() {
                    break;
                }
            }
            let Some(uid) = uid else { continue };
            if uid == 0 || uid == 65534 {
                continue;
            }
            let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();
            *uid_counts.entry(uid).or_insert(0) += 1;
            procs.push(ProcInfo {
                pid,
                uid,
                comm,
                exe,
            });
        }
    }
    let primary_uid = uid_counts
        .iter()
        .max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0)))
        .map(|(u, _)| *u)
        .unwrap_or_else(|| {
            explicit
                .keys()
                .filter_map(|k| k.parse::<u32>().ok())
                .find(|u| *u != 0 && *u != 65534)
                .unwrap_or(1000)
        });
    let installed = desktop_installed(primary_uid);
    let inet = socket_inodes();

    struct RunGroup {
        uid: u32,
        comm: String,
        exe: String,
        processes: u64,
        conns: u64,
    }
    let mut groups: HashMap<String, RunGroup> = HashMap::new();
    for proc in &procs {
        let exe_clean = proc.exe.trim_end_matches(" (deleted)").to_string();
        let exe_base = exe_clean
            .rsplit('/')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        let comm = proc.comm.trim().to_ascii_lowercase();
        let key = if !exe_clean.is_empty() {
            format!("{}:{}", proc.uid, exe_clean.to_ascii_lowercase())
        } else if !comm.is_empty() {
            format!("{}:c:{}", proc.uid, comm)
        } else {
            continue;
        };
        let group = groups.entry(key).or_insert_with(|| RunGroup {
            uid: proc.uid,
            comm: if proc.comm.trim().is_empty() {
                exe_base.clone()
            } else {
                proc.comm.trim().to_string()
            },
            exe: exe_clean.clone(),
            processes: 0,
            conns: 0,
        });
        group.processes += 1;
        group.conns += process_socket_count(proc.pid, &inet);
    }

    let mut entries: HashMap<String, AppEntry> = HashMap::new();
    for app in &installed {
        let key = format!("d:{}:{}", app.uid, app.name.to_ascii_lowercase());
        entries.insert(
            key,
            AppEntry {
                uid: app.uid,
                name: app.name.clone(),
                exe: app.exec.clone(),
                processes: 0,
                conns: 0,
                running: false,
                installed: true,
            },
        );
    }
    let mut used_desktop: HashSet<String> = HashSet::new();
    for (gkey, group) in groups {
        let exe_base = group
            .exe
            .rsplit('/')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        let exe_stem = exe_base
            .split(['.', '-'])
            .next()
            .unwrap_or(&exe_base)
            .to_string();
        let mut best: Option<(u8, String)> = None;
        for app in &installed {
            if app.uid != group.uid {
                continue;
            }
            let dkey = format!("d:{}:{}", app.uid, app.name.to_ascii_lowercase());
            if used_desktop.contains(&dkey) {
                continue;
            }
            let score = desktop_match_score(app, &group.comm, &exe_base, &exe_stem);
            if score == 0 {
                continue;
            }
            if best.as_ref().map_or(true, |(s, k)| score > *s || (score == *s && dkey < *k)) {
                best = Some((score, dkey));
            }
        }
        if let Some((_, dkey)) = best {
            used_desktop.insert(dkey.clone());
            if let Some(entry) = entries.get_mut(&dkey) {
                entry.running = true;
                entry.processes += group.processes;
                entry.conns += group.conns;
                if !group.exe.is_empty() {
                    entry.exe = format!("{} · {}", entry.exe, group.exe);
                }
            }
        } else {
            let name = if !group.comm.trim().is_empty() {
                group.comm.clone()
            } else if !exe_base.is_empty() {
                exe_base.clone()
            } else {
                uid_guess(group.uid)
            };
            entries.insert(
                format!("p:{gkey}"),
                AppEntry {
                    uid: group.uid,
                    name,
                    exe: group.exe,
                    processes: group.processes,
                    conns: group.conns,
                    running: true,
                    installed: false,
                },
            );
        }
    }

    // Explicit UID rules that currently have no process/desktop entry must
    // remain visible so they can be reset from the UI.
    for raw_uid in explicit.keys() {
        let Ok(uid) = raw_uid.parse::<u32>() else {
            continue;
        };
        if uid == 0 || uid == 65534 {
            continue;
        }
        if !entries.values().any(|e| e.uid == uid) {
            entries.insert(
                format!("u:{uid}"),
                AppEntry {
                    uid,
                    name: uid_guess(uid),
                    exe: String::new(),
                    processes: 0,
                    conns: 0,
                    running: false,
                    installed: false,
                },
            );
        }
    }

    let mut apps: Vec<(bool, u64, u64, String, u32, Value)> = Vec::with_capacity(entries.len());
    for entry in entries.into_values() {
        let key = entry.uid.to_string();
        let explicit_rule = explicit.contains_key(&key);
        let action = explicit
            .get(&key)
            .cloned()
            .unwrap_or_else(|| policy.to_string());
        let sort_name = entry.name.to_ascii_lowercase();
        apps.push((
            entry.running,
            entry.conns,
            entry.processes,
            sort_name,
            entry.uid,
            json!({
                "uid": entry.uid,
                "name": entry.name,
                "exe": entry.exe,
                "processes": entry.processes,
                "conns": entry.conns,
                "action": action,
                "explicit": explicit_rule,
                "running": entry.running,
                "installed": entry.installed
            }),
        ));
    }
    apps.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.3.cmp(&b.3))
            .then_with(|| a.4.cmp(&b.4))
    });
    apps.into_iter().map(|(_, _, _, _, _, v)| v).collect()
}

pub struct Firewall {
    cfg: std::sync::Arc<ConfigStore>,
    dry_run: bool,
    lock: Mutex<()>,
    last_error: Mutex<Option<String>>,
    applied: Mutex<bool>,
    /// Whether the daemon's local DNS and proxy listeners are actually bound.
    /// Redirects are only installed for listeners that can receive traffic, so
    /// a bind failure can never blackhole the machine.
    listeners: Mutex<(bool, bool)>,
    iptables: String,
    ip6tables: String,
}

impl Firewall {
    pub fn new(cfg: std::sync::Arc<ConfigStore>, dry_run: bool) -> Self {
        Self {
            cfg,
            dry_run,
            lock: Mutex::new(()),
            last_error: Mutex::new(None),
            applied: Mutex::new(false),
            listeners: Mutex::new((true, true)),
            iptables: find_binary("iptables"),
            ip6tables: find_binary("ip6tables"),
        }
    }

    /// Tell the firewall whether the daemon's DNS and transparent-proxy
    /// listeners are currently bound. `false` keeps the corresponding jump
    /// removed even when the config asks for it.
    pub fn set_listener_ready(&self, dns_ready: bool, proxy_ready: bool) {
        *self.listeners.lock().unwrap() = (dns_ready, proxy_ready);
    }

    pub fn set_dns_listener_ready(&self, ready: bool) {
        self.listeners.lock().unwrap().0 = ready;
    }

    pub fn set_proxy_listener_ready(&self, ready: bool) {
        self.listeners.lock().unwrap().1 = ready;
    }

    pub fn available() -> bool {
        // iptables/ip6tables chains only exist on Linux. Other platforms are
        // honest about it: no firewall, DNS filtering still works.
        if !crate::util::has_kernel_firewall() {
            return false;
        }
        euid() == 0 || has_capability(12)
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().unwrap().clone()
    }

    pub fn applied(&self) -> bool {
        *self.applied.lock().unwrap()
    }

    fn run(&self, argv: &[String]) -> (i32, String, String) {
        if self.dry_run {
            return (0, String::new(), String::new());
        }
        match Command::new(&argv[0]).args(&argv[1..]).output() {
            Ok(out) => (
                out.status.code().unwrap_or(1),
                String::from_utf8_lossy(&out.stdout).to_string(),
                String::from_utf8_lossy(&out.stderr).to_string(),
            ),
            Err(e) => (127, String::new(), e.to_string()),
        }
    }

    fn run_all(&self, argvs: Vec<Vec<String>>) -> Result<Vec<Vec<String>>, String> {
        let mut executed = Vec::new();
        for argv in argvs {
            let (code, stdout, stderr) = self.run(&argv);
            executed.push(argv.clone());
            if code != 0 && !ignorable(&argv, &stderr) {
                let msg = if stderr.trim().is_empty() { stdout.trim().to_string() } else { stderr.trim().to_string() };
                *self.last_error.lock().unwrap() = Some(msg.clone());
                return Err(format!("{}: {msg}", argv.join(" ")));
            }
        }
        *self.last_error.lock().unwrap() = None;
        Ok(executed)
    }

    fn chain_argv(binary: &str, table: &str) -> Vec<Vec<String>> {
        let chains: &[&str] = if table == "filter" { &[CHAIN_APPS] } else { &[CHAIN_DNS, CHAIN_PROXY] };
        let mut out = Vec::new();
        for chain in chains {
            out.push(vec![binary.into(), "-w".into(), "-t".into(), table.into(), "-N".into(), (*chain).into()]);
            out.push(vec![binary.into(), "-w".into(), "-t".into(), table.into(), "-F".into(), (*chain).into()]);
        }
        out
    }

    fn jump_check(binary: &str, table: &str, chain: &str) -> Vec<String> {
        vec![
            binary.into(), "-w".into(), "-t".into(), table.into(), "-C".into(), "OUTPUT".into(),
            "-m".into(), "comment".into(), "--comment".into(), JUMP_COMMENT.into(),
            "-j".into(), chain.into(),
        ]
    }

    fn jump_change(binary: &str, table: &str, chain: &str, op: &str) -> Vec<String> {
        vec![
            binary.into(), "-w".into(), "-t".into(), table.into(), op.into(), "OUTPUT".into(),
            "-m".into(), "comment".into(), "--comment".into(), JUMP_COMMENT.into(),
            "-j".into(), chain.into(),
        ]
    }

    fn set_jump(&self, binary: &str, table: &str, chain: &str, on: bool) -> Result<Vec<Vec<String>>, String> {
        let mut executed = Vec::new();
        if on {
            if self.run(&Self::jump_check(binary, table, chain)).0 == 0 {
                return Ok(executed);
            }
            executed.extend(self.run_all(vec![Self::jump_change(binary, table, chain, "-A")])?);
            return Ok(executed);
        }
        for _ in 0..4 {
            if self.run(&Self::jump_check(binary, table, chain)).0 != 0 {
                break;
            }
            executed.extend(self.run_all(vec![Self::jump_change(binary, table, chain, "-D")])?);
        }
        Ok(executed)
    }

    fn remove_jumps(&self) -> Result<Vec<Vec<String>>, String> {
        let mut executed = Vec::new();
        for binary in [&self.iptables, &self.ip6tables] {
            for (table, chain) in [("filter", CHAIN_APPS), ("nat", CHAIN_DNS), ("nat", CHAIN_PROXY)] {
                executed.extend(self.set_jump(binary, table, chain, false)?);
            }
        }
        Ok(executed)
    }

    pub fn apply(&self) -> Result<Vec<Vec<String>>, String> {
        let _guard = self.lock.lock().unwrap();
        // Dry-run keeps generating and reporting the rule set on every platform
        // (nothing is executed); a real apply needs the Linux kernel hooks.
        if !cfg!(target_os = "linux") && !self.dry_run {
            *self.last_error.lock().unwrap() = Some(NON_LINUX_FIREWALL.into());
            return Err(NON_LINUX_FIREWALL.into());
        }
        match self.apply_unlocked() {
            Ok(executed) => Ok(executed),
            Err(err) => {
                // Never leave a partially-installed redirect behind: if any
                // rule failed, remove all of our own jumps/chains immediately
                // so traffic falls back to the direct path instead of a dead
                // listener.
                let _ = self.clear_unlocked();
                *self.last_error.lock().unwrap() = Some(err.clone());
                *self.applied.lock().unwrap() = false;
                Err(err)
            }
        }
    }

    fn apply_unlocked(&self) -> Result<Vec<Vec<String>>, String> {
        let mut executed = Vec::new();
        let own_uid = euid();
        let conf = self.cfg.snapshot();
        let (dns_ready, proxy_ready) = *self.listeners.lock().unwrap();

        for binary in [&self.iptables, &self.ip6tables] {
            executed.extend(self.run_all(Self::chain_argv(binary, "filter"))?);
            executed.extend(self.run_all(Self::chain_argv(binary, "nat"))?);
        }

        if !conf.protected {
            executed.extend(self.remove_jumps()?);
            *self.applied.lock().unwrap() = false;
            return Ok(executed);
        }

        let bypass_uids = |enabled: fn(&crate::config::AppBypass) -> bool| -> Vec<u32> {
            conf.firewall
                .app_bypass
                .iter()
                .filter(|(_, b)| enabled(b))
                .filter_map(|(uid, _)| uid.parse::<u32>().ok())
                .collect()
        };
        let firewall_bypass = bypass_uids(|b| b.firewall);
        let hijack_bypass = bypass_uids(|b| b.hijack);
        let proxy_bypass = bypass_uids(|b| b.proxy);

        if conf.firewall.enabled {
            for binary in [&self.iptables, &self.ip6tables] {
                // When the transparent TCP proxy is armed, drop QUIC (UDP/443)
                // so browsers fall back to TCP and pass through the proxy,
                // where SNI blocklist enforcement and the exit apply.
                let rules = app_rules_with_firewall_rules(
                    &conf.firewall.policy,
                    &conf.firewall.apps,
                    own_uid,
                    &firewall_bypass,
                    &conf.firewall.ip_denylist,
                    conf.firewall.block_quic || conf.proxy.enabled,
                    &conf.firewall.rules,
                    family_of(binary),
                );
                for rule in &rules {
                    let mut argv: Vec<String> = vec![
                        binary.clone(), "-w".into(), "-t".into(), "filter".into(),
                        "-A".into(), CHAIN_APPS.into(),
                    ];
                    argv.extend(rule.clone());
                    executed.extend(self.run_all(vec![argv])?);
                }
                executed.extend(self.set_jump(binary, "filter", CHAIN_APPS, true)?);
            }
        } else {
            for binary in [&self.iptables, &self.ip6tables] {
                executed.extend(self.set_jump(binary, "filter", CHAIN_APPS, false)?);
            }
        }

        let dns_port = listen_port(&conf.dns.listen, 5300);
        let hijack = conf.dns.hijack && conf.dns.enabled && dns_ready;
        for binary in [&self.iptables, &self.ip6tables] {
            let family = family_of(binary);
            if hijack {
                for rule in dns_rules_with_bypass(dns_port, own_uid, &hijack_bypass, family) {
                    let mut argv: Vec<String> = vec![
                        binary.clone(), "-w".into(), "-t".into(), "nat".into(),
                        "-A".into(), CHAIN_DNS.into(),
                    ];
                    argv.extend(rule);
                    executed.extend(self.run_all(vec![argv])?);
                }
                executed.extend(self.set_jump(binary, "nat", CHAIN_DNS, true)?);
            } else {
                executed.extend(self.set_jump(binary, "nat", CHAIN_DNS, false)?);
            }

            if conf.proxy.enabled && conf.proxy.listen_port() != 0 && proxy_ready {
                let mut exempt_uids = conf.proxy.exempt_uids.clone();
                for uid in &proxy_bypass {
                    if !exempt_uids.contains(uid) {
                        exempt_uids.push(*uid);
                    }
                }
                for rule in proxy_rules(
                    conf.proxy.listen_port(),
                    own_uid,
                    conf.proxy.bypass_lan,
                    &conf.proxy.exempt_cidrs,
                    &exempt_uids,
                    family,
                ) {
                    let mut argv: Vec<String> = vec![
                        binary.clone(), "-w".into(), "-t".into(), "nat".into(),
                        "-A".into(), CHAIN_PROXY.into(),
                    ];
                    argv.extend(rule);
                    executed.extend(self.run_all(vec![argv])?);
                }
                executed.extend(self.set_jump(binary, "nat", CHAIN_PROXY, true)?);
            } else {
                executed.extend(self.set_jump(binary, "nat", CHAIN_PROXY, false)?);
            }
        }
        *self.applied.lock().unwrap() = true;
        Ok(executed)
    }

    fn clear_unlocked(&self) -> Result<Vec<Vec<String>>, String> {
        let mut executed = Vec::new();
        let mut errors: Vec<String> = Vec::new();
        // Remove every jump first, even if one binary/table fails, so a single
        // iptables error never leaves the remaining family redirected.
        for binary in [&self.iptables, &self.ip6tables] {
            for (table, chain) in [("filter", CHAIN_APPS), ("nat", CHAIN_DNS), ("nat", CHAIN_PROXY)] {
                for _ in 0..4 {
                    let check = Self::jump_check(binary, table, chain);
                    if self.run(&check).0 != 0 {
                        break;
                    }
                    match self.run_all(vec![Self::jump_change(binary, table, chain, "-D")]) {
                        Ok(steps) => executed.extend(steps),
                        Err(err) => {
                            errors.push(err);
                            break;
                        }
                    }
                }
            }
        }
        // Flush and delete our own chains; deleting them makes a later
        // startup/cleanup start from a truly clean table.
        for binary in [&self.iptables, &self.ip6tables] {
            for (table, chain) in [("filter", CHAIN_APPS), ("nat", CHAIN_DNS), ("nat", CHAIN_PROXY)] {
                let flush = vec![
                    binary.clone(), "-w".into(), "-t".into(), table.into(), "-F".into(), chain.into(),
                ];
                match self.run_all(vec![flush]) {
                    Ok(steps) => executed.extend(steps),
                    Err(err) => errors.push(err),
                }
                let delete = vec![
                    binary.clone(), "-w".into(), "-t".into(), table.into(), "-X".into(), chain.into(),
                ];
                match self.run_all(vec![delete]) {
                    Ok(steps) => executed.extend(steps),
                    Err(err) => errors.push(err),
                }
            }
        }
        *self.applied.lock().unwrap() = false;
        if errors.is_empty() {
            Ok(executed)
        } else {
            Err(errors.join("; "))
        }
    }

    pub fn clear(&self) -> Result<Vec<Vec<String>>, String> {
        let _guard = self.lock.lock().unwrap();
        self.clear_unlocked()
    }

    pub fn counters(&self) -> HashMap<u32, (u64, u64)> {
        let mut out = HashMap::new();
        if self.dry_run {
            return out;
        }
        let argv = vec![
            self.iptables.clone(), "-w".into(), "-t".into(), "filter".into(),
            "-L".into(), CHAIN_APPS.into(), "-vnx".into(),
        ];
        let (code, stdout, _) = self.run(&argv);
        if code != 0 {
            return out;
        }
        for line in stdout.lines() {
            if let Some(pos) = line.find("rethink-app:") {
                let rest = &line[pos + "rethink-app:".len()..];
                let uid_str: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                let Ok(uid) = uid_str.parse::<u32>() else { continue };
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 {
                    let pkts = parts[0].parse::<u64>().unwrap_or(0);
                    let bytes = parts[1].parse::<u64>().unwrap_or(0);
                    out.insert(uid, (pkts, bytes));
                }
            }
        }
        out
    }

    /// Aggregate packet/byte counters for user-defined firewall rules from
    /// both iptables and ip6tables. Rules can span multiple generated lines;
    /// counters are summed per `rethink-rule:<id>` comment.
    pub fn rule_counters(&self) -> HashMap<String, (u64, u64)> {
        let mut out: HashMap<String, (u64, u64)> = HashMap::new();
        if self.dry_run {
            return out;
        }
        for binary in [&self.iptables, &self.ip6tables] {
            let argv = vec![
                binary.clone(), "-w".into(), "-t".into(), "filter".into(),
                "-L".into(), CHAIN_APPS.into(), "-vnx".into(),
            ];
            let (code, stdout, _) = self.run(&argv);
            if code != 0 {
                continue;
            }
            for line in stdout.lines() {
                let Some(pos) = line.find("rethink-rule:") else { continue };
                let rest = &line[pos + "rethink-rule:".len()..];
                let id: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .collect();
                if id.is_empty() {
                    continue;
                }
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() < 2 {
                    continue;
                }
                let pkts = parts[0].parse::<u64>().unwrap_or(0);
                let bytes = parts[1].parse::<u64>().unwrap_or(0);
                let entry = out.entry(id).or_insert((0, 0));
                entry.0 = entry.0.saturating_add(pkts);
                entry.1 = entry.1.saturating_add(bytes);
            }
        }
        out
    }

    pub fn status(&self) -> Value {
        json!({
            "enabled": self.applied(),
            "error": self.last_error(),
            "dry_run": self.dry_run
        })
    }
}

fn ignorable(argv: &[String], stderr: &str) -> bool {
    let text = stderr.to_ascii_lowercase();
    let has = |flag: &str| argv.iter().any(|a| a == flag);
    if has("-N") && text.contains("chain already exists") {
        return true;
    }
    if has("-d") && (text.contains("does a jump to chain") || text.contains("no such file")) {
        return true;
    }
    if has("-C") && (text.contains("bad rule") || text.contains("no such file")) {
        return true;
    }
    if has("-D") && (text.contains("no such file") || text.contains("bad rule") || text.contains("not found")) {
        return true;
    }
    if has("-F") && text.contains("no chain") {
        return true;
    }
    if has("-X") && (text.contains("no chain") || text.contains("does not exist")) {
        return true;
    }
    false
}

/// True for RFC1918 / loopback / link-local destinations.
pub fn is_lan_ip(ip: &str) -> bool {
    if ip == "::1" || ip == "localhost" {
        return true;
    }
    if ip.contains(':') {
        return ip.starts_with("fe80") || ip.starts_with("fc") || ip.starts_with("fd") || ip.starts_with("ff");
    }
    let Ok(addr) = ip.parse::<Ipv4Addr>() else {
        return false;
    };
    let o = addr.octets();
    let a = o[0];
    let b = o[1];
    a == 10
        || a == 127
        || a == 0
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 169 && b == 254)
        || (a == 100 && (64..=127).contains(&b)) // 100.64.0.0/10 incl. Tailscale/CGNAT
        || a >= 224
}
