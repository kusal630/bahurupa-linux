//! WireGuard `.conf` import and userspace helper management.
//!
//! The daemon never implements the WireGuard protocol itself: validated
//! provider configs are stored privately under the config directory and a
//! pinned `wireproxy` helper (see `packaging/rethink-wg-helper`) exposes each
//! imported config as a loopback SOCKS5 endpoint. Private keys therefore never
//! appear in the JSON config, API status, CLI output or exported config.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct WireGuardPeer {
    pub public_key: String,
    pub preshared_key: Option<String>,
    pub allowed_ips: Vec<String>,
    pub endpoint: String,
    pub persistent_keepalive: Option<u16>,
}

#[derive(Debug, Clone)]
pub struct WireGuardConfig {
    pub addresses: Vec<String>,
    pub private_key: String,
    pub dns: Vec<String>,
    pub mtu: Option<u16>,
    pub peers: Vec<WireGuardPeer>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireGuardSummary {
    pub endpoint: String,
    pub peers: usize,
    pub has_ipv4: bool,
    pub has_ipv6: bool,
    pub has_dns: bool,
    pub has_preshared_key: bool,
}

impl WireGuardConfig {
    pub fn summary(&self) -> WireGuardSummary {
        let allowed: Vec<&str> = self
            .peers
            .iter()
            .flat_map(|p| p.allowed_ips.iter().map(|s| s.as_str()))
            .collect();
        let has_ipv4 = allowed.iter().any(|s| s.parse::<IpAddr>().map(|ip| ip.is_ipv4()).unwrap_or_else(|_| {
            s.split_once('/')
                .and_then(|(ip, _)| ip.parse::<IpAddr>().ok())
                .map(|ip| ip.is_ipv4())
                .unwrap_or(false)
        }));
        let has_ipv6 = allowed.iter().any(|s| s.parse::<IpAddr>().map(|ip| ip.is_ipv6()).unwrap_or_else(|_| {
            s.split_once('/')
                .and_then(|(ip, _)| ip.parse::<IpAddr>().ok())
                .map(|ip| ip.is_ipv6())
                .unwrap_or(false)
        }));
        WireGuardSummary {
            endpoint: self.peers.first().map(|p| p.endpoint.clone()).unwrap_or_default(),
            peers: self.peers.len(),
            has_ipv4,
            has_ipv6,
            has_dns: !self.dns.is_empty(),
            has_preshared_key: self.peers.iter().any(|p| p.preshared_key.is_some()),
        }
    }

    /// Render a sanitized WireGuard config with the loopback SOCKS5 listener
    /// appended for `wireproxy`. Only validated keys/sections are emitted, so
    /// an imported file can never inject extra wireproxy sections.
    pub fn render_wireproxy_config(&self, bind: &str) -> Result<String, String> {
        validate_socks_bind(bind)?;
        let mut out = String::new();
        out.push_str("[Interface]\n");
        out.push_str(&format!("Address = {}\n", self.addresses.join(", ")));
        out.push_str(&format!("PrivateKey = {}\n", self.private_key));
        if !self.dns.is_empty() {
            out.push_str(&format!("DNS = {}\n", self.dns.join(", ")));
        }
        if let Some(mtu) = self.mtu {
            out.push_str(&format!("MTU = {mtu}\n"));
        }
        for peer in &self.peers {
            out.push_str("\n[Peer]\n");
            out.push_str(&format!("PublicKey = {}\n", peer.public_key));
            if let Some(psk) = &peer.preshared_key {
                out.push_str(&format!("PresharedKey = {psk}\n"));
            }
            out.push_str(&format!("AllowedIPs = {}\n", peer.allowed_ips.join(", ")));
            out.push_str(&format!("Endpoint = {}\n", peer.endpoint));
            if let Some(keepalive) = peer.persistent_keepalive {
                out.push_str(&format!("PersistentKeepalive = {keepalive}\n"));
            }
        }
        out.push_str(&format!("\n[Socks5]\nBindAddress = {bind}\n"));
        Ok(out)
    }
}

/// Parse and validate a WireGuard client `.conf` (Proton VPN, Mullvad, IVPN,
/// wg-quick, etc.). Rejects malformed keys/endpoints and non-WireGuard config
/// sections. Unknown scalar keys inside [Interface]/[Peer] are ignored because
/// only the validated allowlisted fields are ever rendered back out.
pub fn parse_wireguard_conf(text: &str) -> Result<WireGuardConfig, String> {
    let text = text.trim_start_matches('\u{feff}');
    if text.trim().is_empty() {
        return Err("empty WireGuard config".into());
    }
    if text.len() > 128 * 1024 {
        return Err("WireGuard config is too large".into());
    }
    #[derive(Clone, Copy, PartialEq)]
    enum Section {
        None,
        Interface,
        Peer,
    }
    let mut section = Section::None;
    let mut have_interface = false;
    let mut private_key = String::new();
    let mut addresses: Vec<String> = Vec::new();
    let mut dns: Vec<String> = Vec::new();
    let mut mtu: Option<u16> = None;
    let mut peers: Vec<WireGuardPeer> = Vec::new();
    let mut current_peer: Option<WireGuardPeer> = None;

    let flush_peer = |peers: &mut Vec<WireGuardPeer>, current: &mut Option<WireGuardPeer>| -> Result<(), String> {
        if let Some(peer) = current.take() {
            if peer.public_key.is_empty() {
                return Err("[Peer] is missing PublicKey".into());
            }
            if peer.endpoint.is_empty() {
                return Err("[Peer] is missing Endpoint".into());
            }
            if peer.allowed_ips.is_empty() {
                return Err("[Peer] is missing AllowedIPs".into());
            }
            peers.push(peer);
        }
        Ok(())
    };

    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let name = line[1..line.len() - 1].trim().to_ascii_lowercase();
            match name.as_str() {
                "interface" => {
                    flush_peer(&mut peers, &mut current_peer)?;
                    section = Section::Interface;
                    have_interface = true;
                }
                "peer" => {
                    flush_peer(&mut peers, &mut current_peer)?;
                    section = Section::Peer;
                    current_peer = Some(WireGuardPeer {
                        public_key: String::new(),
                        preshared_key: None,
                        allowed_ips: Vec::new(),
                        endpoint: String::new(),
                        persistent_keepalive: None,
                    });
                }
                other => {
                    return Err(format!(
                        "unsupported section [{other}]; import a plain WireGuard client config with [Interface] and [Peer] only"
                    ));
                }
            }
            continue;
        }
        let (raw_key, raw_value) = line
            .split_once('=')
            .ok_or_else(|| format!("invalid line in WireGuard config: {}", line.chars().take(40).collect::<String>()))?;
        let key = raw_key.trim().to_ascii_lowercase();
        let value = raw_value.trim();
        if value.is_empty() {
            continue;
        }
        match section {
            Section::None => return Err("WireGuard config has values before any [Interface] section".into()),
            Section::Interface => match key.as_str() {
                "privatekey" => {
                    validate_wg_key(value, "PrivateKey")?;
                    private_key = value.to_string();
                }
                "address" => {
                    for item in split_list(value) {
                        validate_ip_or_cidr(&item, "Address")?;
                        if !addresses.contains(&item) {
                            addresses.push(item);
                        }
                    }
                }
                "dns" => {
                    for item in split_list(value) {
                        validate_dns_server(&item)?;
                        if !dns.contains(&item) {
                            dns.push(item);
                        }
                    }
                }
                "mtu" => {
                    let parsed: u16 = value
                        .parse()
                        .map_err(|_| format!("invalid MTU: {value}"))?;
                    if !(576..=9000).contains(&parsed) {
                        return Err("MTU must be between 576 and 9000".into());
                    }
                    mtu = Some(parsed);
                }
                // Harmless wg-quick options that do not change our userspace proxy.
                "listenport" | "fwmark" | "table" | "saveconfig" | "preup" | "postup" | "predown" | "postdown" => {}
                _ => {}
            },
            Section::Peer => {
                let peer = current_peer
                    .as_mut()
                    .ok_or_else(|| "internal WireGuard parser state error".to_string())?;
                match key.as_str() {
                    "publickey" => {
                        validate_wg_key(value, "PublicKey")?;
                        peer.public_key = value.to_string();
                    }
                    "presharedkey" => {
                        validate_wg_key(value, "PresharedKey")?;
                        peer.preshared_key = Some(value.to_string());
                    }
                    "endpoint" => {
                        validate_endpoint(value)?;
                        peer.endpoint = value.to_string();
                    }
                    "allowedips" => {
                        for item in split_list(value) {
                            validate_ip_or_cidr(&item, "AllowedIPs")?;
                            if !peer.allowed_ips.contains(&item) {
                                peer.allowed_ips.push(item);
                            }
                        }
                    }
                    "persistentkeepalive" => {
                        let parsed: u16 = value
                            .parse()
                            .map_err(|_| format!("invalid PersistentKeepalive: {value}"))?;
                        peer.persistent_keepalive = Some(parsed);
                    }
                    _ => {}
                }
            }
        }
    }
    flush_peer(&mut peers, &mut current_peer)?;
    if !have_interface {
        return Err("missing [Interface] section".into());
    }
    if private_key.is_empty() {
        return Err("[Interface] is missing PrivateKey".into());
    }
    if addresses.is_empty() {
        return Err("[Interface] is missing Address".into());
    }
    if peers.is_empty() {
        return Err("missing [Peer] section".into());
    }
    Ok(WireGuardConfig {
        addresses,
        private_key,
        dns,
        mtu,
        peers,
    })
}

fn split_list(value: &str) -> Vec<String> {
    value
        .split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn base64_val(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn validate_wg_key(value: &str, label: &str) -> Result<(), String> {
    let bytes = value.as_bytes();
    if bytes.len() != 44 || bytes[43] != b'=' {
        return Err(format!("{label} must be a 44-character base64 WireGuard key"));
    }
    // 32 bytes encode as 43 base64 characters + '=' padding. Decode all 43
    // data characters, checking the final quartet's 2 zero padding bits.
    let mut out = [0u8; 32];
    let mut oi = 0usize;
    let mut i = 0usize;
    while i < 40 {
        let a = base64_val(bytes[i]).ok_or_else(|| format!("{label} is not valid base64"))? as u32;
        let b = base64_val(bytes[i + 1]).ok_or_else(|| format!("{label} is not valid base64"))? as u32;
        let c = base64_val(bytes[i + 2]).ok_or_else(|| format!("{label} is not valid base64"))? as u32;
        let d = base64_val(bytes[i + 3]).ok_or_else(|| format!("{label} is not valid base64"))? as u32;
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out[oi] = ((n >> 16) & 0xff) as u8;
        out[oi + 1] = ((n >> 8) & 0xff) as u8;
        out[oi + 2] = (n & 0xff) as u8;
        oi += 3;
        i += 4;
    }
    let a = base64_val(bytes[40]).ok_or_else(|| format!("{label} is not valid base64"))? as u32;
    let b = base64_val(bytes[41]).ok_or_else(|| format!("{label} is not valid base64"))? as u32;
    let c = base64_val(bytes[42]).ok_or_else(|| format!("{label} is not valid base64"))? as u32;
    if c & 0x03 != 0 {
        return Err(format!("{label} has invalid padding bits"));
    }
    out[oi] = ((a << 2) | (b >> 4)) as u8;
    out[oi + 1] = (((b & 0x0f) << 4) | (c >> 2)) as u8;
    let _ = &out;
    Ok(())
}

fn validate_ip_or_cidr(value: &str, label: &str) -> Result<(), String> {
    if let Some((ip, prefix)) = value.split_once('/') {
        let addr: IpAddr = ip
            .parse()
            .map_err(|_| format!("invalid {label} address: {value}"))?;
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| format!("invalid {label} prefix: {value}"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err(format!("invalid {label} prefix: {value}"));
        }
        Ok(())
    } else {
        value
            .parse::<IpAddr>()
            .map(|_| ())
            .map_err(|_| format!("invalid {label}: {value}"))
    }
}

fn validate_dns_server(value: &str) -> Result<(), String> {
    // WireGuard DNS may be an IP, IP:port, or hostname (wireproxy resolves it).
    let host = if let Some(rest) = value.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else if value.matches(':').count() == 1 && !value.contains(|c: char| c.is_alphabetic()) {
        value.split(':').next().unwrap_or("")
    } else {
        value
    };
    if host.is_empty()
        || host.len() > 253
        || host.chars().any(|c| c.is_whitespace() || c == '/' || c == '#' || c == '\\')
    {
        return Err(format!("invalid DNS server: {value}"));
    }
    Ok(())
}

fn validate_endpoint(value: &str) -> Result<(), String> {
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| format!("invalid Endpoint (missing ]): {value}"))?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = after
            .strip_prefix(':')
            .ok_or_else(|| format!("invalid Endpoint (missing :port): {value}"))?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(format!("invalid IPv6 Endpoint: {value}"));
        }
        (host, port)
    } else {
        if value.contains(':') && value.matches(':').count() > 1 {
            return Err(format!("IPv6 Endpoint must use [address]:port: {value}"));
        }
        let (host, port) = value
            .rsplit_once(':')
            .ok_or_else(|| format!("Endpoint must be host:port: {value}"))?;
        (host, port)
    };
    if host.is_empty()
        || host.len() > 253
        || host
            .chars()
            .any(|c| c.is_whitespace() || c == '/' || c == '\\' || c == '#' || c == '[' || c == ']')
    {
        return Err(format!("invalid Endpoint host: {value}"));
    }
    let port: u16 = port
        .parse()
        .map_err(|_| format!("invalid Endpoint port: {value}"))?;
    if port == 0 {
        return Err("Endpoint port must be 1-65535".into());
    }
    Ok(())
}

fn validate_socks_bind(bind: &str) -> Result<(), String> {
    let (host, port) = bind
        .rsplit_once(':')
        .ok_or_else(|| "invalid SOCKS bind address".to_string())?;
    if host != "127.0.0.1" {
        return Err("WireGuard SOCKS bind must be loopback 127.0.0.1".into());
    }
    let port: u16 = port
        .parse()
        .map_err(|_| "invalid SOCKS bind port".to_string())?;
    if port == 0 {
        return Err("invalid SOCKS bind port".into());
    }
    Ok(())
}

fn validate_wg_id(id: &str) -> Result<(), String> {
    if id.is_empty()
        || id.len() > 48
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("invalid WireGuard config id".into());
    }
    Ok(())
}

/// Validate a WireGuard id and turn it into the private config path.
pub fn config_path(dir: &Path, id: &str) -> Result<PathBuf, String> {
    validate_wg_id(id)?;
    Ok(dir.join(format!("{id}.conf")))
}

/// Atomically write a private (0600) WireGuard config into `dir`.
pub fn write_private_config(dir: &Path, id: &str, contents: &str) -> Result<PathBuf, String> {
    let path = config_path(dir, id)?;
    fs::create_dir_all(dir).map_err(|e| format!("create wireguard dir: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    let tmp = dir.join(format!(".{id}.tmp"));
    {
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp)
            .map_err(|e| format!("create WireGuard config: {e}"))?;
        file.write_all(contents.as_bytes())
            .map_err(|e| format!("write WireGuard config: {e}"))?;
        file.sync_all().map_err(|e| format!("sync WireGuard config: {e}"))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &path).map_err(|e| format!("save WireGuard config: {e}"))?;
    Ok(path)
}

const ISO_CODES: &str = "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW";

/// Normalise a user-provided country/exit label: 2-letter codes are uppercased,
/// longer names are trimmed (max 40 chars).
pub fn normalise_country(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.chars().count() == 2 && trimmed.chars().all(|c| c.is_ascii_alphabetic()) {
        return trimmed.to_ascii_uppercase();
    }
    trimmed.chars().take(40).collect()
}

/// Infer an exit country code from a filename or profile name (Proton VPN
/// style names include `US-NY`, `DE`, `JP`, etc.). Returns an empty string when
/// no known country token is present.
pub fn infer_country(hint: &str) -> String {
    let lower = hint.to_ascii_lowercase();
    for (name, code) in [
        ("united states", "US"),
        ("united kingdom", "UK"),
        ("netherlands", "NL"),
        ("germany", "DE"),
        ("france", "FR"),
        ("switzerland", "CH"),
        ("sweden", "SE"),
        ("japan", "JP"),
        ("singapore", "SG"),
        ("canada", "CA"),
        ("australia", "AU"),
        ("poland", "PL"),
        ("romania", "RO"),
        ("india", "IN"),
        ("brazil", "BR"),
        ("italy", "IT"),
        ("spain", "ES"),
        ("norway", "NO"),
        ("finland", "FI"),
        ("denmark", "DK"),
        ("austria", "AT"),
        ("belgium", "BE"),
        ("czech", "CZ"),
        ("ireland", "IE"),
        ("israel", "IL"),
        ("turkey", "TR"),
        ("south korea", "KR"),
        ("taiwan", "TW"),
        ("hong kong", "HK"),
        ("mexico", "MX"),
        ("argentina", "AR"),
        ("south africa", "ZA"),
    ] {
        if lower.contains(name) {
            return code.to_string();
        }
    }
    for token in hint.split(|c: char| !c.is_ascii_alphanumeric()) {
        let upper = token.to_ascii_uppercase();
        if upper == "UK" {
            return "UK".into();
        }
        if upper.len() == 2 && ISO_CODES.split(' ').any(|c| c == upper) {
            return upper;
        }
    }
    String::new()
}

static HELPER_INSTALL_LOCK: Mutex<()> = Mutex::new(());

/// Ensure the pinned `wireproxy` helper binary is installed, automatically
/// running the packaged `rethink-wg-helper install` script when the root
/// rethinkd service has not installed it yet. This lets the app/API/CLI import
/// WireGuard configs without asking the user to open a terminal.
pub fn ensure_helper_installed() -> Result<PathBuf, String> {
    if let Some(path) = helper_binary() {
        return Ok(path);
    }
    let _guard = HELPER_INSTALL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(path) = helper_binary() {
        return Ok(path);
    }
    let mut script: Option<PathBuf> = None;
    for candidate in [
        "/usr/bin/rethink-wg-helper",
        "/usr/local/bin/rethink-wg-helper",
    ] {
        let path = PathBuf::from(candidate);
        if is_executable(&path) {
            script = Some(path);
            break;
        }
    }
    if script.is_none() {
        if let Some(paths) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&paths) {
                let path = dir.join("rethink-wg-helper");
                if is_executable(&path) {
                    script = Some(path);
                    break;
                }
            }
        }
    }
    let script = script.ok_or_else(|| {
        "WireGuard helper is missing (rethink-wg-helper script not found); reinstall the rethinkd package".to_string()
    })?;
    let output = Command::new(&script)
        .arg("install")
        .output()
        .map_err(|e| format!("run {} install: {e}", script.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        return Err(format!(
            "automatic WireGuard helper install failed: {}",
            if detail.is_empty() {
                format!("{} exited with {}", script.display(), output.status)
            } else {
                detail
            }
        ));
    }
    helper_binary().ok_or_else(|| {
        "rethink-wg-helper install finished but wireproxy was not found in the expected path".to_string()
    })
}

/// Locate the pinned `wireproxy` helper binary. An explicit `RETHINK_WIREPROXY`
/// override wins (used by packaging/tests); otherwise the system install paths
/// and finally `PATH` are checked.
pub fn helper_binary() -> Option<PathBuf> {
    if let Ok(raw) = std::env::var("RETHINK_WIREPROXY") {
        let raw = raw.trim();
        if !raw.is_empty() {
            let p = PathBuf::from(raw);
            if is_executable(&p) {
                return Some(p);
            }
        }
    }
    for candidate in [
        "/usr/lib/rethinkd/wireproxy",
        "/var/lib/rethinkd/wireproxy",
        "/usr/local/lib/rethinkd/wireproxy",
        "/usr/local/bin/wireproxy",
        "/usr/bin/wireproxy",
    ] {
        let p = PathBuf::from(candidate);
        if is_executable(&p) {
            return Some(p);
        }
    }
    let exe = if cfg!(windows) { "wireproxy.exe" } else { "wireproxy" };
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let p = dir.join(exe);
            if is_executable(&p) {
                return Some(p);
            }
        }
    }
    None
}

fn is_executable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn log_tail(path: &Path, max: usize) -> String {
    let Ok(bytes) = fs::read(path) else {
        return String::new();
    };
    let start = bytes.len().saturating_sub(max);
    let text = String::from_utf8_lossy(&bytes[start..]).trim().to_string();
    if text.is_empty() {
        String::new()
    } else {
        format!(": {text}")
    }
}

/// Manages one `wireproxy` child process per imported WireGuard config.
pub struct WireGuardManager {
    children: Mutex<HashMap<String, Child>>,
}

impl Default for WireGuardManager {
    fn default() -> Self {
        Self::new()
    }
}

impl WireGuardManager {
    pub fn new() -> Self {
        Self {
            children: Mutex::new(HashMap::new()),
        }
    }

    pub fn available(&self) -> bool {
        helper_binary().is_some()
    }

    pub fn is_running(&self, id: &str) -> bool {
        let mut map = self.children.lock().unwrap();
        let Some(child) = map.get_mut(id) else {
            return false;
        };
        match child.try_wait() {
            Ok(None) => true,
            _ => {
                map.remove(id);
                false
            }
        }
    }

    pub fn running_ids(&self) -> Vec<String> {
        let mut map = self.children.lock().unwrap();
        let ids: Vec<String> = map.keys().cloned().collect();
        let mut alive = Vec::new();
        for id in ids {
            let keep = map
                .get_mut(&id)
                .and_then(|c| c.try_wait().ok().map(|s| s.is_none()))
                .unwrap_or(false);
            if keep {
                alive.push(id);
            } else {
                map.remove(&id);
            }
        }
        alive.sort();
        alive
    }

    /// Ensure the userspace WireGuard helper for `id` is running and listening
    /// on loopback (`127.0.0.1:port`). The helper config must already exist.
    pub fn ensure(&self, id: &str, config_path: &Path, port: u16) -> Result<(), String> {
        validate_wg_id(id)?;
        if !config_path.is_file() {
            return Err(format!(
                "WireGuard config file for this profile is missing ({}); re-import it",
                config_path.display()
            ));
        }
        if self.is_running(id) {
            return Ok(());
        }
        let bin = ensure_helper_installed()?;
        let log_path = config_path.with_extension("log");
        let mut log = {
            let mut opts = OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            opts.open(&log_path)
                .map_err(|e| format!("open wireproxy log: {e}"))?
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&log_path, fs::Permissions::from_mode(0o600));
        }
        let _ = writeln!(
            log,
            "--- starting wireproxy for {id} ({}:{port}) ---",
            "127.0.0.1"
        );
        let stderr_clone = log.try_clone().map_err(|e| format!("clone wireproxy log: {e}"))?;
        let mut cmd = Command::new(&bin);
        cmd.arg("-c")
            .arg(config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(stderr_clone));
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::process::CommandExt;
            unsafe {
                cmd.pre_exec(|| {
                    // Die with the daemon so no orphan listener is left behind.
                    libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
                    Ok(())
                });
            }
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("start wireproxy: {e}"))?;
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        let deadline = Instant::now() + Duration::from_millis(6000);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    return Err(format!(
                        "wireproxy exited ({status}){}",
                        log_tail(&log_path, 400)
                    ));
                }
                Ok(None) => {}
                Err(err) => return Err(format!("check wireproxy process: {err}")),
            }
            if TcpStream::connect_timeout(&addr, Duration::from_millis(120)).is_ok() {
                // It is possible the child exited right after the port opened;
                // verify it is still alive before committing the handle.
                match child.try_wait() {
                    Ok(None) => {
                        self.children.lock().unwrap().insert(id.to_string(), child);
                        return Ok(());
                    }
                    Ok(Some(status)) => {
                        return Err(format!(
                            "wireproxy exited ({status}){}",
                            log_tail(&log_path, 400)
                        ));
                    }
                    Err(err) => return Err(format!("check wireproxy process: {err}")),
                }
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "wireproxy did not start listening on 127.0.0.1:{port}{}",
                    log_tail(&log_path, 400)
                ));
            }
            std::thread::sleep(Duration::from_millis(40));
        }
    }

    pub fn stop(&self, id: &str) {
        let child = self.children.lock().unwrap().remove(id);
        if let Some(mut child) = child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    pub fn stop_all(&self) {
        let children: Vec<Child> = {
            let mut map = self.children.lock().unwrap();
            map.drain().map(|(_, c)| c).collect()
        };
        for mut child in children {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// Stop every helper except the currently active profile so switching
    /// exits does not leave idle tunnels resident in memory.
    pub fn stop_except(&self, keep: Option<&str>) {
        let removed: Vec<Child> = {
            let mut map = self.children.lock().unwrap();
            let ids: Vec<String> = map
                .keys()
                .filter(|id| keep.map(|k| *id != k).unwrap_or(true))
                .cloned()
                .collect();
            ids.into_iter().filter_map(|id| map.remove(&id)).collect()
        };
        for mut child in removed {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn parse_sample_and_render_loopback_socks() {
        // Build valid 44-char base64 keys without external crates.
        fn key(seed: u8) -> String {
            const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let data: Vec<u8> = (0..32u8).map(|i| i.wrapping_add(seed)).collect();
            let mut out = String::new();
            for chunk in data.chunks(3) {
                let b0 = chunk[0] as u32;
                let b1 = *chunk.get(1).unwrap_or(&0) as u32;
                let b2 = *chunk.get(2).unwrap_or(&0) as u32;
                let n = (b0 << 16) | (b1 << 8) | b2;
                out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
                out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
                if chunk.len() > 1 {
                    out.push(ALPHABET[((n >> 6) & 63) as usize] as char);
                } else {
                    out.push('=');
                }
                if chunk.len() > 2 {
                    out.push(ALPHABET[(n & 63) as usize] as char);
                } else {
                    out.push('=');
                }
            }
            out
        }
        let text = format!(
            "[Interface]\nAddress = 10.2.0.2/32\nPrivateKey = {}\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = vpn.example.com:51820\nPersistentKeepalive = 25\n",
            key(1),
            key(7)
        );
        let cfg = super::parse_wireguard_conf(&text).unwrap();
        let summary = cfg.summary();
        assert_eq!(summary.endpoint, "vpn.example.com:51820");
        assert!(summary.has_ipv4 && summary.has_ipv6 && summary.has_dns);
        let rendered = cfg.render_wireproxy_config("127.0.0.1:18120").unwrap();
        assert!(rendered.contains("[Socks5]\nBindAddress = 127.0.0.1:18120"));
        assert!(!rendered.contains("[TCPClientTunnel]"));
    }

    #[test]
    fn rejects_bad_or_injected_config() {
        assert!(super::parse_wireguard_conf("").is_err());
        assert!(super::parse_wireguard_conf("[Interface]\nPrivateKey = nope\n").is_err());
        assert!(super::parse_wireguard_conf(
            "[Interface]\nAddress = 10.0.0.2/32\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n[Socks5]\nBindAddress = 0.0.0.0:1080\n"
        )
        .is_err());
        assert!(super::parse_wireguard_conf(
            "[Interface]\nAddress = not-an-ip\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        )
        .is_err());
    }

    #[test]
    fn infers_country_tokens() {
        assert_eq!(super::infer_country("ProtonVPN_US-NY#12.conf"), "US");
        assert_eq!(super::infer_country("ProtonVPN_DE_#1.conf"), "DE");
        assert_eq!(super::infer_country("Netherlands-Amsterdam.conf"), "NL");
        assert_eq!(super::infer_country("wgcf-profile.conf"), "");
        assert_eq!(super::normalise_country("de"), "DE");
        assert_eq!(super::normalise_country("  Germany "), "Germany");
    }
}
