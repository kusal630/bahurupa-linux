//! rethinkctl — control the rethinkd daemon from a terminal.

use rethink_core::client::{call, call_timeout, config_path, ui_url};
use rethink_core::config::random_token;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::{Duration, Instant};

fn usage() {
    println!(
        "rethinkctl — Control Bahurupa (Linux)\n\n\
         USAGE:\n  rethinkctl [COMMAND] [OPTIONS]\n\n\
         COMMANDS:\n  status                          daemon status (default)
  setup [--standard] [--dry-run]  install + enable at boot with admin prompt (falls back to limited standard mode)
  autostart on|off|status         per-user login autostart for standard mode
  root-autostart on|off|status    root system service boot autostart (asks admin once if needed)
  on | off                        enable/disable protection\n  block <domain>                  block a domain\n  allow <domain>                  allow a domain (overrides lists)\n  unblock <domain>                remove a per-domain rule\n  app list                        list apps\n  app block|allow|reset <uid>     per-app firewall rule\n  set-policy allow|block          default app policy\n  firewall list                   custom firewall rules + what each blocked\n  firewall add <name> [--id ID] [--action block|allow] [--app UID[,UID]] [--domain D[,D]] [--ip CIDR[,CIDR]] [--port P[,P]] [--protocol any|tcp|udp] [--note TEXT] [--disabled]\n  firewall update <id> [--name N] [--action block|allow] [--app UID[,UID]] [--domain D[,D]] [--ip CIDR[,CIDR]] [--port P[,P]] [--protocol any|tcp|udp] [--note TEXT]\n  firewall enable|disable|toggle <id> | firewall delete <id>\n  list                            show blocklists\n  refresh                         re-download enabled lists\n  test <domain>                   check a domain against the rules\n  dns                             show DNS settings\n  upstream <type> [url]           set upstream (system|doh|dot|plain)\n  blockmode [mode]                show/set blocked reply (sinkhole|nxdomain|servfail|refused)\n  mode [both|dns|firewall]        show/set filtering modules\n  proxy                           show proxy settings + imported profiles\n  proxy-check-ips                 probe every saved profile and list its public IP + duplicates\n  proxy-set <type> <host> <port> [user]\n  proxy-on | proxy-off\n  proxy-import <file|-> [--activate] [--replace]\n  proxy-import --url <url> [--activate] [--replace]\n  proxy-import-wg <file|-> [--name N] [--country CC] [--activate]  import a WireGuard .conf\n  proxy-use <index>               activate an imported profile\n  proxy-remove <index>            delete an imported profile\n  proxy-test [host:port] [--index N]  test CONNECT/SOCKS5 tunnel\n  proxy-ip [--direct]             show the current public IP (through the proxy unless --direct)\n  proxy-rotate                    rotate to the next saved proxy and verify its public IP\n  proxy-release <ip|profile> [--use] | --all  release a public IP/profile from cooldown (optionally switch now)\n  proxy-auto on|off|status [--every-min N | --every-sec N]  automatic public-IP rotation\n  log [-n N]                      tail the DNS query log\n  bypass                          show DNS bypass status\n  bypass on|off                   enable/disable bypass profile\n  bypass probe [--full] [--apply] probe DoH/DoT endpoints\n  bypass activate                 probe (if needed) and apply bypass\n  bypass set <key> <value>        update a bypass setting\n  ui [--open]                     print (and optionally open) the web UI URL\n  token [--rotate]                show or rotate the API token\n"
    );
}

fn setup_usage() {
    println!(
        "rethinkctl setup — install Bahurupa and start it at boot\n\n\
         USAGE:\n  rethinkctl setup [--standard] [--dry-run] [--help]\n\n\
         OPTIONS:\n  --standard    skip the admin prompt and install standard (limited) per-user mode\n  --dry-run     print the install plan without changing the system\n  --help, -h    show this help\n"
    );
}

fn autostart_usage() {
    println!(
        "rethinkctl autostart — manage per-user login autostart\n\n\
         USAGE:\n  rethinkctl autostart on|off|status\n"
    );
}

fn get<'a>(args: &'a [String], index: usize) -> Result<&'a str, String> {
    args.get(index)
        .map(|s| s.as_str())
        .ok_or_else(|| format!("missing argument at position {}", index + 1))
}

/// Parse options shared by `firewall add` and `firewall update`.
fn parse_firewall_options(
    items: &[String],
    payload: &mut serde_json::Map<String, Value>,
    allow_id: bool,
) -> Result<(), String> {
    let append = |payload: &mut serde_json::Map<String, Value>, key: &str, raw: &str| {
        let entry = payload
            .entry(key.to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Some(arr) = entry.as_array_mut() {
            for part in raw.split(',').map(str::trim).filter(|p| !p.is_empty()) {
                arr.push(json!(part));
            }
        }
    };
    let mut i = 0;
    while i < items.len() {
        let opt = items[i].as_str();
        match opt {
            "--name" => {
                i += 1;
                let v = items.get(i).ok_or("--name needs a value")?;
                payload.insert("name".into(), json!(v));
            }
            "--id" if allow_id => {
                i += 1;
                let v = items.get(i).ok_or("--id needs a value")?;
                payload.insert("id".into(), json!(v));
            }
            "--action" => {
                i += 1;
                let v = items.get(i).ok_or("--action needs block|allow")?;
                if v != "block" && v != "allow" {
                    return Err("--action must be block or allow".into());
                }
                payload.insert("action".into(), json!(v));
            }
            "--protocol" => {
                i += 1;
                let v = items.get(i).ok_or("--protocol needs any|tcp|udp")?;
                payload.insert("protocol".into(), json!(v));
            }
            "--note" => {
                i += 1;
                let v = items.get(i).ok_or("--note needs a value")?;
                payload.insert("note".into(), json!(v));
            }
            "--app" | "--apps" | "--uid" => {
                i += 1;
                let v = items.get(i).ok_or("--app needs a UID or comma list")?;
                append(payload, "app_uids", v);
            }
            "--domain" | "--domains" => {
                i += 1;
                let v = items.get(i).ok_or("--domain needs a value")?;
                append(payload, "domains", v);
            }
            "--ip" | "--ips" => {
                i += 1;
                let v = items.get(i).ok_or("--ip needs a CIDR or comma list")?;
                append(payload, "ips", v);
            }
            "--port" | "--ports" => {
                i += 1;
                let v = items.get(i).ok_or("--port needs a port or comma list")?;
                append(payload, "ports", v);
            }
            "--disabled" => {
                payload.insert("enabled".into(), json!(false));
            }
            "--enabled" => {
                payload.insert("enabled".into(), json!(true));
            }
            other => return Err(format!("unknown firewall option: {other}")),
        }
        i += 1;
    }
    Ok(())
}

fn run(args: &[String]) -> Result<i32, String> {
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("status");
    // `--help`/`-h` after a subcommand must print help, never execute the
    // command (e.g. `rethinkctl setup --help` used to run setup).
    if args.iter().skip(1).any(|a| a == "--help" || a == "-h") {
        match cmd {
            "setup" => setup_usage(),
            "autostart" => autostart_usage(),
            _ => usage(),
        }
        return Ok(0);
    }
    match cmd {
        "help" | "-h" | "--help" => {
            usage();
            Ok(0)
        }
        "version" | "--version" | "-V" => {
            println!("rethinkctl {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        "status" => {
            let s = call("GET", "/api/status", None)?;
            let dns = &s["dns"];
            let fw = &s["firewall"];
            let px = &s["proxy"];
            println!(
                "rethinkd {}  uptime {}s  running as {}",
                s["version"].as_str().unwrap_or("?"),
                s["uptime_s"].as_i64().unwrap_or(0),
                s["running_as"].as_str().unwrap_or("?")
            );
            println!(
                "protection : {}",
                if s["protected"].as_bool().unwrap_or(false) { "ON" } else { "OFF" }
            );
            let privileged = s["privileged"].as_bool().unwrap_or(false);
            if s["dry_run"].as_bool().unwrap_or(false) {
                println!("privilege  : dry-run (rules generated, not applied)");
            } else if privileged {
                println!("privilege  : administrator mode (firewall + port 53 available)");
            } else {
                println!("privilege  : standard mode (limited: firewall and port 53 need admin rights)");
            }
            println!(
                "dns        : {} queries, {} blocked ({}%), upstream {} → {}",
                dns["queries"].as_u64().unwrap_or(0),
                dns["blocked"].as_u64().unwrap_or(0),
                dns["block_rate"].as_f64().unwrap_or(0.0),
                dns["upstream"].as_str().unwrap_or("?"),
                dns["upstream_url"].as_str().unwrap_or("?")
            );
            println!(
                "firewall   : {}, policy {}, {} app(s) blocked",
                if fw["enabled"].as_bool().unwrap_or(false) { "active" } else { "inactive" },
                fw["policy"].as_str().unwrap_or("?"),
                fw["apps_blocked"].as_u64().unwrap_or(0)
            );
            if px["enabled"].as_bool().unwrap_or(false) {
                println!("proxy      : on → {}", px["endpoint"].as_str().unwrap_or("?"));
            } else {
                println!("proxy      : off");
            }
            if let Some(svc) = s.get("service") {
                println!(
                    "root service: installed={} boot-autostart={} active={}",
                    svc["root"]["installed"].as_bool().unwrap_or(false),
                    svc["root"]["enabled"].as_bool().unwrap_or(false),
                    svc["root"]["active"].as_bool().unwrap_or(false)
                );
                println!(
                    "user autostart: {}",
                    if svc["user"]["autostart"].as_bool().unwrap_or(false) { "on" } else { "off" }
                );
            }
            if let Some(err) = fw["error"].as_str() {
                println!("warning    : {err}");
            }
            Ok(0)
        }
        "setup" => {
            if !cfg!(target_os = "linux") {
                println!(
                    "Administrator service setup is only available on Linux (systemd + iptables).\n\
                     On this platform run `rethinkd --config {}` manually; DNS filtering on a high port still works.",
                    config_path().display()
                );
                return Ok(0);
            }
            let dry = args.iter().any(|a| a == "--dry-run");
            let force_standard = args.iter().any(|a| a == "--standard");
            let Some(bin) = find_rethinkd() else {
                return Err("rethinkd binary not found (install the package or build the workspace)".into());
            };
            let cfg = config_path();
            if dry && !force_standard {
                let status = std::process::Command::new(&bin)
                    .args(["--install-system", "--enable", "--dry-run"])
                    .status()
                    .map_err(|e| format!("run {}: {e}", bin.display()))?;
                if !status.success() {
                    return Err("install plan failed".into());
                }
                println!("setup plan: if you approve the admin prompt, rethinkd installs the system service and enables it at boot.");
                println!("If declined, it falls back to standard (limited) mode with a per-user login autostart.");
                return Ok(0);
            }
            if !force_standard {
                if let Some(pkexec) = which("pkexec") {
                    println!("Requesting administrator permission to install the system service at boot...");
                    let status = std::process::Command::new(&pkexec)
                        .arg(&bin)
                        .args(["--install-system", "--enable"])
                        .status();
                    match status {
                        Ok(st) if st.success() => {
                            println!("Administrator mode enabled: rethinkd runs as a system service and starts at boot.");
                            return Ok(0);
                        }
                        Ok(_) => {
                            println!("Administrator permission was not granted — falling back to standard (limited) mode.");
                        }
                        Err(e) => {
                            println!("Could not request administrator permission ({e}) — falling back to standard (limited) mode.");
                        }
                    }
                } else {
                    println!("pkexec/polkit is not available — falling back to standard (limited) mode.");
                }
            }
            let status = std::process::Command::new(&bin)
                .arg("--install-user-autostart")
                .arg("--enable")
                .arg("--config")
                .arg(&cfg)
                .status()
                .map_err(|e| format!("run {}: {e}", bin.display()))?;
            if !status.success() {
                return Err("standard-mode autostart failed".into());
            }
            println!("Bahurupa will start at login in standard mode. Firewall rules and port-53 hijack need administrator mode (run `rethinkctl setup` again to approve it).");
            Ok(0)
        }
        "autostart" => {
            if !cfg!(target_os = "linux") {
                println!("autostart is only supported on Linux (systemd/XDG); start `rethinkd --config PATH` manually on this platform.");
                return Ok(0);
            }
            let sub = args.get(1).map(|s| s.as_str()).unwrap_or("status");
            let base = std::env::var("XDG_CONFIG_HOME")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .map(std::path::PathBuf::from)
                .or_else(|| std::env::var("HOME").ok().map(|h| std::path::PathBuf::from(h).join(".config")))
                .unwrap_or_else(|| std::path::PathBuf::from(".config"));
            let unit = base.join("systemd/user/rethinkd.service");
            let desktop = base.join("autostart/rethink-root-daemon.desktop");
            let system_unit = ["/lib/systemd/system/rethinkd.service", "/usr/lib/systemd/system/rethinkd.service", "/etc/systemd/system/rethinkd.service"]
                .iter()
                .find(|p| std::path::Path::new(p).is_file())
                .map(|p| p.to_string());
            match sub {
                "status" => {
                    println!("system service unit : {}", system_unit.unwrap_or_else(|| "not installed".into()));
                    println!("user service unit   : {}", if unit.is_file() { unit.display().to_string() } else { "not installed".into() });
                    println!("XDG autostart       : {}", if desktop.is_file() { desktop.display().to_string() } else { "not installed".into() });
                    Ok(0)
                }
                "on" => {
                    let bin = find_rethinkd().ok_or_else(|| "rethinkd binary not found".to_string())?;
                    let status = std::process::Command::new(&bin)
                        .args(["--install-user-autostart", "--enable", "--config"])
                        .arg(config_path())
                        .status()
                        .map_err(|e| format!("run {}: {e}", bin.display()))?;
                    if status.success() { Ok(0) } else { Err("autostart on failed".into()) }
                }
                "off" => {
                    let _ = std::process::Command::new("systemctl")
                        .args(["--user", "disable", "--now", "rethinkd.service"])
                        .status();
                    let _ = std::fs::remove_file(&unit);
                    let _ = std::fs::remove_file(&desktop);
                    println!("per-user autostart disabled");
                    Ok(0)
                }
                other => Err(format!("unknown autostart command: {other} (use on|off|status)")),
            }
        }
        "root-autostart" => {
            if !cfg!(target_os = "linux") {
                println!("root service autostart is only supported on Linux (systemd).");
                return Ok(0);
            }
            let sub = args.get(1).map(|s| s.as_str()).unwrap_or("status");
            if !matches!(sub, "on" | "off" | "status") {
                return Err(format!("unknown root-autostart command: {sub} (use on|off|status)"));
            }
            if sub == "status" {
                let svc = match call("GET", "/api/service", None) {
                    Ok(v) => v,
                    Err(_) => {
                        let bin = find_rethinkd().ok_or_else(|| "rethinkd binary not found".to_string())?;
                        let out = std::process::Command::new(&bin)
                            .args(["--service-autostart", "status"])
                            .output()
                            .map_err(|e| format!("run {}: {e}", bin.display()))?;
                        serde_json::from_slice::<Value>(&out.stdout)
                            .map_err(|e| format!("parse service status: {e}"))?
                    }
                };
                println!(
                    "root service: installed={} boot-autostart={} active={}",
                    svc["root"]["installed"].as_bool().unwrap_or(false),
                    svc["root"]["enabled"].as_bool().unwrap_or(false),
                    svc["root"]["active"].as_bool().unwrap_or(false)
                );
                println!(
                    "user autostart: {}",
                    if svc["user"]["autostart"].as_bool().unwrap_or(false) { "on" } else { "off" }
                );
                return Ok(0);
            }
            let enabled = sub == "on";
            // Prefer the already-running root daemon (no extra password prompt).
            if let Ok(status) = call("GET", "/api/status", None) {
                if status["privileged"].as_bool().unwrap_or(false) {
                    let result = call(
                        "POST",
                        "/api/service/autostart",
                        Some(&json!({"target": "root", "enabled": enabled})),
                    )?;
                    println!("{}", result["message"].as_str().unwrap_or("updated"));
                    return Ok(0);
                }
            }
            let bin = find_rethinkd().ok_or_else(|| "rethinkd binary not found".to_string())?;
            let action = if enabled { "on" } else { "off" };
            let status = if cfg!(unix) && rethink_core::util::euid() == 0 {
                std::process::Command::new(&bin)
                    .args(["--service-autostart", action])
                    .status()
            } else if let Some(pkexec) = which("pkexec") {
                std::process::Command::new(pkexec)
                    .arg(&bin)
                    .args(["--service-autostart", action])
                    .status()
            } else {
                return Err("administrator permission required (pkexec not available; run as root: rethinkd --service-autostart on|off)".into());
            }
            .map_err(|e| format!("run service autostart: {e}"))?;
            if !status.success() {
                return Err("service autostart change was not granted".into());
            }
            Ok(0)
        }
        "ui" => {
            let url = ui_url();
            println!("{url}");
            if args.iter().any(|a| a == "--open") {
                open_in_browser(&url);
            }
            Ok(0)
        }
        "token" => {
            if args.iter().any(|a| a == "--rotate") {
                // Touch the API so a live daemon is required, as before.
                call("POST", "/api/settings", Some(&json!({})))?;
                let token_file = config_path()
                    .parent()
                    .map(|p| p.join("token"))
                    .unwrap_or_else(|| std::path::PathBuf::from("token"));
                let new_token = random_token(24);
                std::fs::write(&token_file, format!("{new_token}\n")).map_err(|e| format!("write token: {e}"))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o640));
                }
                println!("token rotated — run `rethinkctl ui` again");
            } else {
                println!("{}", ui_url());
            }
            Ok(0)
        }
        "on" | "off" => {
            call("POST", "/api/protected", Some(&json!({"on": cmd == "on"})))?;
            println!("protection {}", if cmd == "on" { "enabled" } else { "disabled" });
            Ok(0)
        }
        "block" | "allow" => {
            let domain = get(args, 1)?;
            call("POST", "/api/dns/domain", Some(&json!({"domain": domain, "action": cmd})))?;
            println!("{} {domain}", if cmd == "block" { "blocked" } else { "allowed" });
            Ok(0)
        }
        "unblock" => {
            let domain = get(args, 1)?;
            call("DELETE", &format!("/api/dns/domain/{domain}"), None)?;
            println!("removed rule for {domain}");
            Ok(0)
        }
        "rewrite" => {
            if args.get(1).map(|s| s.as_str()) == Some("list") || args.get(1).is_none() {
                let data = call("GET", "/api/dns", None)?;
                let map = data["rewrites"].as_object().cloned().unwrap_or_default();
                if map.is_empty() {
                    println!("no local DNS rewrite rules");
                }
                for (domain, target) in map {
                    println!("{domain} -> {}", target.as_str().unwrap_or("?"));
                }
                return Ok(0);
            }
            let domain = get(args, 1)?;
            let target = get(args, 2)?;
            call("POST", "/api/dns/rewrite", Some(&json!({"domain": domain, "target": target})))?;
            println!("rewrite {domain} -> {target}");
            Ok(0)
        }
        "unrewrite" => {
            let domain = get(args, 1)?;
            call("DELETE", &format!("/api/dns/rewrite/{domain}"), None)?;
            println!("removed rewrite for {domain}");
            Ok(0)
        }
        "app" => {
            let sub = args.get(1).map(|s| s.as_str()).unwrap_or("list");
            if sub == "list" {
                let data = call("GET", "/api/apps", None)?;
                println!("policy: {}", data["policy"].as_str().unwrap_or("?"));
                let apps = data["apps"].as_array().cloned().unwrap_or_default();
                for app in apps.iter().take(40) {
                    let explicit = if app["explicit"].as_bool().unwrap_or(false) { " *" } else { "" };
                    println!(
                        "  {:>6}  {:<20} {:<6} conns={}{}",
                        app["uid"].as_u64().unwrap_or(0),
                        app["name"].as_str().unwrap_or("?"),
                        app["action"].as_str().unwrap_or("?"),
                        app["conns"].as_u64().unwrap_or(0),
                        explicit
                    );
                }
                if apps.len() > 40 {
                    println!("  … {} more", apps.len() - 40);
                }
                return Ok(0);
            }
            if sub == "usage" {
                let data = call("GET", "/api/apps/usage", None)?;
                println!("{}", data["note"].as_str().unwrap_or(""));
                for app in data["apps"].as_array().cloned().unwrap_or_default().iter().take(40) {
                    println!(
                        "  {:>6}  {:<20} conns={:<4} procs={:<3} packets={:<8} bytes={}",
                        app["uid"].as_u64().unwrap_or(0),
                        app["name"].as_str().unwrap_or("?"),
                        app["conns"].as_u64().unwrap_or(0),
                        app["processes"].as_u64().unwrap_or(0),
                        app["packets"].as_u64().unwrap_or(0),
                        app["bytes"].as_u64().unwrap_or(0),
                    );
                }
                return Ok(0);
            }
            let uid: u32 = get(args, 2)?.parse().map_err(|_| "uid must be a number".to_string())?;
            match sub {
                "reset" => call("DELETE", &format!("/api/apps/{uid}"), None)?,
                "block" | "allow" => call("POST", "/api/apps", Some(&json!({"uid": uid, "action": sub})))?,
                other => return Err(format!("unknown app command: {other} (use list|block|allow|reset)")),
            };
            println!("app uid {uid}: {sub}");
            Ok(0)
        }
        "set-policy" => {
            let value = get(args, 1)?;
            if value != "allow" && value != "block" {
                return Err("policy must be allow|block".into());
            }
            call("POST", "/api/policy", Some(&json!({"policy": value})))?;
            println!("default policy: {value}");
            Ok(0)
        }
        "quic" => {
            let enabled = match args.get(1).map(|s| s.as_str()) {
                Some("on") => true,
                Some("off") => false,
                Some("status") | None => {
                    let data = call("GET", "/api/apps", None)?;
                    println!(
                        "QUIC block: {}",
                        if data["block_quic"].as_bool().unwrap_or(false) { "on" } else { "off" }
                    );
                    return Ok(0);
                }
                Some(other) => return Err(format!("unknown quic action: {other} (use on|off|status)")),
            };
            call("POST", "/api/firewall", Some(&json!({"block_quic": enabled})))?;
            println!("QUIC block: {}", if enabled { "on" } else { "off" });
            Ok(0)
        }
        "ipblock" => {
            let sub = args.get(1).map(|s| s.as_str()).unwrap_or("list");
            let data = call("GET", "/api/apps", None)?;
            let mut list: Vec<String> = data["ip_denylist"]
                .as_array()
                .map(|a| a.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect())
                .unwrap_or_default();
            match sub {
                "list" => {
                    if list.is_empty() {
                        println!("IP denylist is empty");
                    }
                    for cidr in list {
                        println!("{cidr}");
                    }
                }
                "add" | "remove" => {
                    let cidr = get(args, 2)?.to_string();
                    if sub == "add" {
                        if !list.iter().any(|c| c.eq_ignore_ascii_case(&cidr)) {
                            list.push(cidr.clone());
                        }
                    } else {
                        list.retain(|c| !c.eq_ignore_ascii_case(&cidr));
                    }
                    call("POST", "/api/firewall", Some(&json!({"ip_denylist": list})))?;
                    println!("ipblock {sub} {cidr}");
                }
                other => return Err(format!("unknown ipblock action: {other} (use list|add|remove)")),
            }
            Ok(0)
        }
        "firewall" => {
            let sub = args.get(1).map(|s| s.as_str()).unwrap_or("list");
            match sub {
                "list" | "rules" | "status" => {
                    let data = call("GET", "/api/firewall/rules", None)?;
                    let rules = data["rules"].as_array().cloned().unwrap_or_default();
                    if rules.is_empty() {
                        println!("no custom firewall rules");
                    }
                    for rule in rules {
                        let enabled = rule["enabled"].as_bool().unwrap_or(false);
                        let mark = if enabled { "x" } else { " " };
                        println!(
                            "[{mark}] {:<20} {:<5} {}",
                            rule["id"].as_str().unwrap_or("?"),
                            rule["action"].as_str().unwrap_or("?"),
                            rule["name"].as_str().unwrap_or("?")
                        );
                        let list = |key: &str| -> String {
                            rule[key]
                                .as_array()
                                .map(|a| {
                                    a.iter()
                                        .filter_map(|v| match v {
                                            Value::String(s) => Some(s.clone()),
                                            Value::Number(n) => Some(n.to_string()),
                                            _ => None,
                                        })
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                })
                                .unwrap_or_default()
                        };
                        let domains = list("domains");
                        let ips = list("ips");
                        let apps = list("app_uids");
                        let ports = list("ports");
                        let protocol = rule["protocol"].as_str().unwrap_or("any");
                        let detail = [
                            (!domains.is_empty()).then(|| format!("domains={domains}")),
                            (!ips.is_empty()).then(|| format!("ips={ips}")),
                            (!apps.is_empty()).then(|| format!("apps={apps}")),
                            (!ports.is_empty()).then(|| format!("ports={ports}")),
                            (protocol != "any").then(|| format!("protocol={protocol}")),
                        ]
                        .into_iter()
                        .flatten()
                        .collect::<Vec<_>>()
                        .join(" ");
                        if !detail.is_empty() {
                            println!("      {detail}");
                        }
                        println!(
                            "      blocked={} (dns={}) packets={} bytes={}",
                            rule["blocked"].as_u64().unwrap_or(0),
                            rule["blocked_queries"].as_u64().unwrap_or(0),
                            rule["packets"].as_u64().unwrap_or(0),
                            rule["bytes"].as_u64().unwrap_or(0)
                        );
                        for ev in rule["recent_blocked"].as_array().cloned().unwrap_or_default().iter().take(5) {
                            let app = ev["app"].as_str().filter(|s| !s.is_empty()).unwrap_or("unknown app");
                            let uid = ev["uid"].as_u64().map(|u| format!(" ({u})")).unwrap_or_default();
                            println!(
                                "      - {} {} {}{} x{}",
                                ev["kind"].as_str().unwrap_or("?"),
                                ev["target"].as_str().unwrap_or("?"),
                                app,
                                uid,
                                ev["count"].as_u64().unwrap_or(1)
                            );
                        }
                    }
                }
                "add" => {
                    let name = get(args, 2)?.to_string();
                    let mut payload = serde_json::Map::new();
                    payload.insert("name".into(), json!(name));
                    parse_firewall_options(&args[3..], &mut payload, true)?;
                    let result = call("POST", "/api/firewall/rules", Some(&Value::Object(payload)))?;
                    let saved = result["rules"]
                        .as_array()
                        .and_then(|a| a.last())
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                    println!(
                        "saved rule {} ({})",
                        saved["id"].as_str().unwrap_or("?"),
                        saved["name"].as_str().unwrap_or("?")
                    );
                }
                "update" | "edit" => {
                    let id = get(args, 2)?.to_string();
                    let mut payload = serde_json::Map::new();
                    parse_firewall_options(&args[3..], &mut payload, false)?;
                    if payload.is_empty() {
                        return Err("firewall update needs at least one option".into());
                    }
                    call(
                        "PUT",
                        &format!("/api/firewall/rules/{id}"),
                        Some(&Value::Object(payload)),
                    )?;
                    println!("updated rule {id}");
                }
                "enable" | "disable" | "toggle" => {
                    let id = get(args, 2)?.to_string();
                    let enabled = match sub {
                        "enable" => true,
                        "disable" => false,
                        _ => {
                            let data = call("GET", "/api/firewall/rules", None)?;
                            let current = data["rules"]
                                .as_array()
                                .and_then(|a| a.iter().find(|r| r["id"].as_str() == Some(id.as_str())))
                                .and_then(|r| r["enabled"].as_bool())
                                .ok_or_else(|| format!("firewall rule '{id}' not found"))?;
                            !current
                        }
                    };
                    call(
                        "POST",
                        &format!("/api/firewall/rules/{id}/toggle"),
                        Some(&json!({"enabled": enabled})),
                    )?;
                    println!("rule {id}: {}", if enabled { "enabled" } else { "disabled" });
                }
                "delete" | "remove" => {
                    let id = get(args, 2)?.to_string();
                    call("DELETE", &format!("/api/firewall/rules/{id}"), None)?;
                    println!("deleted rule {id}");
                }
                other => {
                    return Err(format!(
                        "unknown firewall action: {other} (use list|add|update|enable|disable|toggle|delete)"
                    ))
                }
            }
            Ok(0)
        }
        "list" => {
            let data = call("GET", "/api/blocklists", None)?;
            for cat in data["categories"].as_array().cloned().unwrap_or_default() {
                let mark = if cat["enabled"].as_bool().unwrap_or(false) { "x" } else { " " };
                let err = cat["last_error"]
                    .as_str()
                    .map(|e| format!("  ! {e}"))
                    .unwrap_or_default();
                println!(
                    " [{mark}] {:<10} {:>8} domains{err}",
                    cat["id"].as_str().unwrap_or("?"),
                    cat["domains"].as_u64().unwrap_or(0)
                );
            }
            for entry in data["custom"].as_array().cloned().unwrap_or_default() {
                let mark = if entry["enabled"].as_bool().unwrap_or(false) { "x" } else { " " };
                let err = entry["last_error"]
                    .as_str()
                    .map(|e| format!("  ! {e}"))
                    .unwrap_or_default();
                println!(
                    " [{mark}] {} ({} domains){err}",
                    entry["url"].as_str().unwrap_or("?"),
                    entry["domains"].as_u64().unwrap_or(0)
                );
            }
            println!(
                "total: {} domains from {} lists",
                data["totals"]["domains"].as_u64().unwrap_or(0),
                data["totals"]["enabled"].as_u64().unwrap_or(0)
            );
            Ok(0)
        }
        "refresh" => {
            let result = call_timeout("POST", "/api/blocklists/refresh", Some(&json!({})), Duration::from_secs(300))?;
            println!(
                "refreshed {} categories, {} domains",
                result["categories"].as_u64().unwrap_or(0),
                result["domains"].as_u64().unwrap_or(0)
            );
            Ok(0)
        }
        "test" => {
            let domain = get(args, 1)?;
            let result = call("POST", "/api/blocklists/test", Some(&json!({"domain": domain})))?;
            let verdict = if result["blocked"].as_bool().unwrap_or(false) { "BLOCKED" } else { "allowed" };
            println!(
                "{domain}: {verdict} ({})",
                result["reason"].as_str().unwrap_or("null")
            );
            Ok(0)
        }
        "dns" => {
            let data = call("GET", "/api/dns", None)?;
            println!(
                "upstream : {} {}",
                data["upstream"]["type"].as_str().unwrap_or("?"),
                data["upstream"]["url"].as_str().unwrap_or("")
            );
            println!(
                "hijack   : {}  listen {}",
                if data["hijack"].as_bool().unwrap_or(false) { "on" } else { "off" },
                data["listen"].as_str().unwrap_or("?")
            );
            println!(
                "queries  : {} total, {} blocked",
                data["queries"].as_u64().unwrap_or(0),
                data["blocked"].as_u64().unwrap_or(0)
            );
            println!(
                "overrides: {} blocked, {} allowed",
                data["block"].as_array().map(|a| a.len()).unwrap_or(0),
                data["allow"].as_array().map(|a| a.len()).unwrap_or(0)
            );
            Ok(0)
        }
        "upstream" => {
            let kind = get(args, 1)?;
            if !matches!(kind, "system" | "doh" | "dot" | "plain") {
                return Err("upstream type must be system|doh|dot|plain".into());
            }
            let url = args.get(2).map(|s| s.as_str()).unwrap_or("");
            call("POST", "/api/dns/upstream", Some(&json!({"type": kind, "url": url})))?;
            println!("upstream set to {} {}", kind, url);
            Ok(0)
        }
        "blockmode" => {
            if let Some(mode) = args.get(1) {
                let result = call("POST", "/api/dns/blockmode", Some(&json!({"mode": mode})))?;
                println!("block mode: {}", result["block_mode"].as_str().unwrap_or("?"));
            } else {
                let data = call("GET", "/api/dns", None)?;
                println!("block mode: {}", data["block_mode"].as_str().unwrap_or("?"));
            }
            Ok(0)
        }
        "mode" => {
            if let Some(mode) = args.get(1) {
                let result = call("POST", "/api/mode", Some(&json!({"mode": mode})))?;
                println!("mode: {}", result["mode"].as_str().unwrap_or("?"));
            } else {
                let status = call("GET", "/api/status", None)?;
                println!("mode: {}", status["mode"].as_str().unwrap_or("?"));
            }
            Ok(0)
        }
        "proxy" => {
            let data = call("GET", "/api/proxy", None)?;
            println!("{}", serde_json::to_string_pretty(&data).unwrap_or_default());
            Ok(0)
        }
        "proxy-check-ips" | "proxy-ips" => {
            let deadline = Instant::now() + Duration::from_secs(45);
            let _ = call_timeout(
                "POST",
                "/api/proxy/profiles/refresh",
                Some(&json!({})),
                Duration::from_secs(10),
            )?;
            loop {
                let data = call("GET", "/api/proxy", None)?;
                let busy = data["profile_probe"]["busy"].as_bool().unwrap_or(false);
                if !busy || Instant::now() >= deadline {
                    let exit_ips = &data["exit_ips"];
                    let profiles = data["profiles"].as_array().cloned().unwrap_or_default();
                    let checked = exit_ips["checked"].as_u64().unwrap_or(0);
                    let total = exit_ips["profiles"].as_u64().unwrap_or(profiles.len() as u64);
                    let unique = exit_ips["unique"].as_u64().unwrap_or(0);
                    let failed = exit_ips["failed"].as_u64().unwrap_or(0);
                    if busy {
                        println!("exit IP probe still running after 45s (showing partial results)");
                    }
                    println!(
                        "exit IPs: {checked} checked, {unique} distinct, {failed} failed of {total} saved profile(s)"
                    );
                    for p in &profiles {
                        let idx = p["index"].as_u64().unwrap_or(0);
                        let name = p["name"].as_str().unwrap_or("?");
                        let endpoint = format!(
                            "{}://{}:{}",
                            p["type"].as_str().unwrap_or("?"),
                            p["host"].as_str().unwrap_or("?"),
                            p["port"].as_u64().unwrap_or(0)
                        );
                        let probe = &p["ip_probe"];
                        let ok = probe["ok"].as_bool().unwrap_or(false);
                        let ip = p["public_ip"].as_str().unwrap_or("");
                        if !ip.is_empty() {
                            println!(
                                "  [{idx}] {name}  {endpoint}  public IP {ip}{}",
                                if ok { "" } else { " (last known; probe failed)" }
                            );
                        } else {
                            println!("  [{idx}] {name}  {endpoint}  public IP not checked");
                        }
                        if !ok {
                            if let Some(err) = probe["error"].as_str().filter(|s| !s.is_empty()) {
                                println!("        probe error: {err}");
                            }
                        }
                    }
                    for g in exit_ips["duplicate_groups"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default()
                    {
                        let ip = g["ip"].as_str().unwrap_or("?");
                        let names: Vec<&str> = g["profiles"]
                            .as_array()
                            .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                            .unwrap_or_default();
                        println!(
                            "duplicate public IP {ip} shared by {} exit(s): {}",
                            names.len(),
                            names.join(", ")
                        );
                    }
                    return Ok(0);
                }
                if Instant::now() >= deadline {
                    return Err("exit IP probe timed out".into());
                }
                std::thread::sleep(Duration::from_millis(300));
            }
        }
        "proxy-set" => {
            let kind = get(args, 1)?;
            if !matches!(kind, "http" | "socks5" | "https" | "socks5s") {
                return Err("type must be http|socks5|https|socks5s".into());
            }
            let host = get(args, 2)?;
            let port: u16 = get(args, 3)?.parse().map_err(|_| "port must be a number".to_string())?;
            let user = args.get(4).map(|s| s.as_str()).unwrap_or("");
            call(
                "POST",
                "/api/proxy",
                Some(&json!({"type": kind, "host": host, "port": port, "username": user})),
            )?;
            println!("proxy set: {kind}://{host}:{port}");
            Ok(0)
        }
        "proxy-exempt-uids" => {
            let raw = get(args, 1)?;
            let mut uids = Vec::new();
            for part in raw.split(',') {
                let part = part.trim();
                if part.is_empty() {
                    continue;
                }
                let uid: u32 = part
                    .parse()
                    .map_err(|_| format!("invalid UID: {part}"))?;
                if !uids.contains(&uid) {
                    uids.push(uid);
                }
            }
            if uids.is_empty() {
                return Err("provide one or more numeric UIDs".into());
            }
            call(
                "POST",
                "/api/proxy",
                Some(&json!({"exempt_uids": uids})),
            )?;
            println!(
                "proxy exempt UIDs: {}",
                uids.iter().map(|u| u.to_string()).collect::<Vec<_>>().join(", ")
            );
            Ok(0)
        }
        "proxy-on" | "proxy-off" => {
            call("POST", "/api/proxy/toggle", Some(&json!({"enabled": cmd == "proxy-on"})))?;
            println!("proxy {}", if cmd == "proxy-on" { "enabled" } else { "disabled" });
            Ok(0)
        }
        "proxy-import" => {
            use std::io::Read;
            let mut url: Option<String> = None;
            let mut source: Option<String> = None;
            let mut activate = false;
            let mut replace = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--url" => {
                        i += 1;
                        url = Some(get(args, i)?.to_string());
                    }
                    "--activate" => activate = true,
                    "--replace" => replace = true,
                    "--text" => {
                        i += 1;
                        source = Some(get(args, i)?.to_string());
                    }
                    other if source.is_none() && url.is_none() => source = Some(other.to_string()),
                    other => return Err(format!("unexpected argument: {other}")),
                }
                i += 1;
            }
            let payload = if let Some(url) = url {
                json!({"url": url, "activate": activate, "replace": replace})
            } else {
                let spec = source.ok_or_else(|| "provide a file, '-', --text or --url".to_string())?;
                let text = if spec == "-" {
                    let mut buf = String::new();
                    std::io::stdin().read_to_string(&mut buf).map_err(|e| e.to_string())?;
                    buf
                } else if spec.contains("://") && !spec.contains('\n') {
                    // Allow proxy URIs on the command line too.
                    spec
                } else {
                    std::fs::read_to_string(&spec).map_err(|e| format!("read {spec}: {e}"))?
                };
                json!({"text": text, "activate": activate, "replace": replace})
            };
            let data = call_timeout("POST", "/api/proxy/import", Some(&payload), Duration::from_secs(20))?;
            println!(
                "imported {} proxies ({} saved, {} added)",
                data["imported"].as_u64().unwrap_or(0),
                data["total"].as_u64().unwrap_or(0),
                data["added"].as_u64().unwrap_or(0)
            );
            for p in data["profiles"].as_array().cloned().unwrap_or_default() {
                println!(
                    "  [{}] {} {}://{}:{} {}{}",
                    p["index"].as_u64().unwrap_or(0),
                    p["name"].as_str().unwrap_or("?"),
                    p["type"].as_str().unwrap_or("?"),
                    p["host"].as_str().unwrap_or("?"),
                    p["port"].as_u64().unwrap_or(0),
                    if p["username"].as_str().map(|s| !s.is_empty()).unwrap_or(false) {
                        format!("user={}", p["username"].as_str().unwrap_or(""))
                    } else {
                        String::new()
                    },
                    if p["active"].as_bool().unwrap_or(false) { "  *ACTIVE*" } else { "" }
                );
            }
            Ok(0)
        }
        "proxy-import-wg" | "proxy-wireguard" => {
            use std::io::Read;
            let mut spec: Option<String> = None;
            let mut name: Option<String> = None;
            let mut country: Option<String> = None;
            let mut activate = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--name" => {
                        i += 1;
                        name = Some(get(args, i)?.to_string());
                    }
                    "--country" => {
                        i += 1;
                        country = Some(get(args, i)?.to_string());
                    }
                    "--activate" => activate = true,
                    other if spec.is_none() => spec = Some(other.to_string()),
                    other => return Err(format!("unexpected argument: {other}")),
                }
                i += 1;
            }
            let spec = spec.ok_or_else(|| "provide a WireGuard .conf file or '-' for stdin".to_string())?;
            let (text, filename) = if spec == "-" {
                let mut buf = String::new();
                std::io::stdin().read_to_string(&mut buf).map_err(|e| e.to_string())?;
                (buf, None)
            } else {
                let text = std::fs::read_to_string(&spec).map_err(|e| format!("read {spec}: {e}"))?;
                let filename = std::path::Path::new(&spec)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(|s| s.to_string());
                (text, filename)
            };
            let mut payload = json!({
                "text": text,
                "activate": activate,
            });
            if let Some(n) = name {
                payload["name"] = json!(n);
            }
            if let Some(c) = country {
                payload["country"] = json!(c);
            }
            if let Some(f) = filename {
                payload["filename"] = json!(f);
            }
            let data = call_timeout("POST", "/api/proxy/import-wireguard", Some(&payload), Duration::from_secs(20))?;
            let p = &data["profile"];
            println!(
                "imported WireGuard profile [{}] {} ({}) on {}:{}",
                p["index"].as_u64().unwrap_or(0),
                p["name"].as_str().unwrap_or("?"),
                if p["country"].as_str().unwrap_or("").is_empty() { "country auto" } else { p["country"].as_str().unwrap_or("") },
                p["host"].as_str().unwrap_or("127.0.0.1"),
                p["port"].as_u64().unwrap_or(0),
            );
            println!("endpoint : {}", p["endpoint"].as_str().unwrap_or("?"));
            println!("wireguard: helper port {} · {} peer(s)", p["port"].as_u64().unwrap_or(0), p["peers"].as_u64().unwrap_or(0));
            if data["activated"].as_bool().unwrap_or(false) {
                if let Some(ip) = data["public_ip"]["ip"].as_str() {
                    println!("activated: yes (public IP {ip})");
                } else {
                    println!("activated: yes");
                }
            } else if data["activation_requested"].as_bool().unwrap_or(false) {
                let warning = data["warning"]
                    .as_str()
                    .or_else(|| data["error"].as_str())
                    .unwrap_or("WireGuard tunnel verification failed");
                println!("activated: no");
                eprintln!("rethinkctl: {warning}");
                return Ok(1);
            } else {
                println!(
                    "activated: no (use `rethinkctl proxy-use {}` to test and select it; the tunnel is verified before switching)",
                    p["index"].as_u64().unwrap_or(0)
                );
            }
            Ok(0)
        }
        "proxy-use" => {
            let index: u64 = get(args, 1)?.parse().map_err(|_| "index must be a number".to_string())?;
            let data = call("POST", "/api/proxy/use", Some(&json!({"index": index})))?;
            println!(
                "using {}://{}:{}",
                data["type"].as_str().unwrap_or("?"),
                data["host"].as_str().unwrap_or("?"),
                data["port"].as_u64().unwrap_or(0)
            );
            Ok(0)
        }
        "proxy-remove" => {
            let index: u64 = get(args, 1)?.parse().map_err(|_| "index must be a number".to_string())?;
            let data = call("DELETE", &format!("/api/proxy/profile/{index}"), None)?;
            println!("removed profile {index} ({} remaining)", data["profile_count"].as_u64().unwrap_or(0));
            Ok(0)
        }
        "proxy-test" => {
            let mut target: Option<String> = None;
            let mut index: Option<u64> = None;
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--index" {
                    i += 1;
                    index = Some(get(args, i)?.parse().map_err(|_| "index must be a number".to_string())?);
                } else if target.is_none() {
                    target = Some(args[i].clone());
                } else {
                    return Err(format!("unexpected argument: {}", args[i]));
                }
                i += 1;
            }
            let mut payload = json!({});
            if let Some(t) = target {
                payload["target"] = json!(t);
            }
            if let Some(idx) = index {
                payload["index"] = json!(idx);
            }
            let data = call_timeout("POST", "/api/proxy/test", Some(&payload), Duration::from_secs(15))?;
            if data["ok"].as_bool().unwrap_or(false) {
                println!("{}", data["detail"].as_str().unwrap_or("tunnel OK"));
                println!("endpoint: {}", data["endpoint"].as_str().unwrap_or("?"));
                println!("target  : {}", data["target"].as_str().unwrap_or("?"));
                println!("elapsed : {} ms", data["elapsed_ms"].as_u64().unwrap_or(0));
                Ok(0)
            } else {
                Err(data["error"].as_str().unwrap_or("proxy tunnel failed").to_string())
            }
        }
        "proxy-ip" => {
            let direct = args.iter().skip(1).any(|a| a == "--direct");
            let payload = if direct {
                json!({"direct": true})
            } else {
                json!({})
            };
            let data = call_timeout("POST", "/api/proxy/public-ip", Some(&payload), Duration::from_secs(15))?;
            let ip = data["public_ip"]["ip"].as_str().unwrap_or("").trim().to_string();
            if data["ok"].as_bool().unwrap_or(false) && !ip.is_empty() {
                let via = data["public_ip"]["via_proxy"].as_bool().unwrap_or(false);
                println!("public IP : {ip}");
                println!("via       : {}", if via { "proxy" } else { "direct" });
                let endpoint = data["public_ip"]["endpoint"].as_str().unwrap_or("");
                if !endpoint.is_empty() {
                    println!("endpoint  : {endpoint}");
                }
                println!(
                    "elapsed   : {} ms",
                    data["public_ip"]["elapsed_ms"].as_u64().unwrap_or(0)
                );
                Ok(0)
            } else {
                let err = data["error"]
                    .as_str()
                    .or_else(|| data["public_ip"]["error"].as_str())
                    .unwrap_or("could not determine public IP");
                Err(format!("public IP check failed: {err}"))
            }
        }
        "proxy-dedupe" => {
            let probe_missing = !args.iter().any(|a| a == "--no-probe");
            let replace_with_tor = !args.iter().any(|a| a == "--keep-duplicates");
            let result = call_timeout(
                "POST",
                "/api/proxy/profiles/dedupe",
                Some(&json!({"probe_missing": probe_missing, "replace_with_tor": replace_with_tor})),
                Duration::from_secs(300),
            )?;
            println!("{}", result.get("message").and_then(|v| v.as_str()).unwrap_or("dedupe complete"));
            if let Some(removed) = result.get("removed").and_then(|v| v.as_array()) {
                for r in removed { println!("  removed {} ({})", r.get("name").and_then(|v| v.as_str()).unwrap_or("?"), r.get("ip").and_then(|v| v.as_str()).unwrap_or("?")); }
            }
            if let Some(added) = result.get("added").and_then(|v| v.as_array()) {
                for a in added { println!("  added {} {}://{}:{}", a.get("name").and_then(|v| v.as_str()).unwrap_or("?"), a.get("kind").and_then(|v| v.as_str()).unwrap_or("?"), a.get("host").and_then(|v| v.as_str()).unwrap_or("?"), a.get("port").and_then(|v| v.as_u64()).unwrap_or(0)); }
            }
            Ok(0)
        }
        "proxy-rotate" => {
            let data = call_timeout(
                "POST",
                "/api/proxy/rotate",
                Some(&json!({})),
                Duration::from_secs(60),
            )?;
            let attempts = data["attempts"].as_array().cloned().unwrap_or_default();
            if data["ok"].as_bool().unwrap_or(false) {
                println!("{}", data["message"].as_str().unwrap_or("public IP rotated"));
                if let Some(profile) = data["profile"].as_object() {
                    println!(
                        "profile  : [{}] {} {}",
                        profile.get("index").and_then(|v| v.as_u64()).unwrap_or(0),
                        profile.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                        profile.get("endpoint").and_then(|v| v.as_str()).unwrap_or("?")
                    );
                }
                println!("attempts : {}", attempts.len());
                for a in &attempts {
                    let mark = if a["ok"].as_bool().unwrap_or(false) { "OK " } else { "ERR" };
                    let detail = if a["ok"].as_bool().unwrap_or(false) {
                        format!(
                            "{} ({} ms){}",
                            a["ip"].as_str().unwrap_or("?"),
                            a["elapsed_ms"].as_u64().unwrap_or(0),
                            if a["same_ip"].as_bool().unwrap_or(false) { " same IP" } else { "" }
                        )
                    } else {
                        a["error"].as_str().unwrap_or("failed").to_string()
                    };
                    println!(
                        "  [{mark}] [{}] {} {}  {}",
                        a["index"].as_u64().unwrap_or(0),
                        a["profile"].as_str().unwrap_or(""),
                        a["endpoint"].as_str().unwrap_or("?"),
                        detail,
                    );
                }
                Ok(0)
            } else {
                let msg = data["error"]
                    .as_str()
                    .or_else(|| data["message"].as_str())
                    .unwrap_or("public IP rotation failed");
                Err(msg.to_string())
            }
        }
        "proxy-release" => {
            let mut target: Option<String> = None;
            let mut all = false;
            let mut use_now = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--all" => all = true,
                    "--use" => use_now = true,
                    "--help" | "-h" => {
                        println!(
                            "rethinkctl proxy-release — release a public IP/profile from rotation cooldown\n\nUSAGE:\n  rethinkctl proxy-release <ip|profile> [--use]\n  rethinkctl proxy-release --all\n\nOPTIONS:\n  --use   switch to the matching saved profile now and verify its public IP\n  --all   clear all cooldown records"
                        );
                        return Ok(0);
                    }
                    other if other.starts_with('-') => {
                        return Err(format!("unexpected argument: {other}"));
                    }
                    other => {
                        if target.is_some() {
                            return Err("only one <ip|profile> selector is accepted".into());
                        }
                        target = Some(other.to_string());
                    }
                }
                i += 1;
            }
            if !all && target.is_none() {
                return Err("usage: rethinkctl proxy-release <ip|profile> [--use] | --all".into());
            }
            let mut payload = serde_json::Map::new();
            if all {
                payload.insert("all".into(), json!(true));
            } else if let Some(t) = target {
                let trimmed = t.trim();
                if trimmed.contains('.') || trimmed.contains(':') {
                    payload.insert("ip".into(), json!(trimmed));
                } else {
                    payload.insert("profile".into(), json!(trimmed));
                }
            }
            if use_now {
                payload.insert("use".into(), json!(true));
            }
            let timeout = if use_now { 120 } else { 20 };
            let data = call_timeout(
                "POST",
                "/api/proxy/rotation/release",
                Some(&Value::Object(payload)),
                Duration::from_secs(timeout),
            )?;
            if data["ok"].as_bool().unwrap_or(false) {
                println!(
                    "{}",
                    data["message"]
                        .as_str()
                        .unwrap_or("cooldown released")
                );
                if use_now {
                    if let Some(ip) = data["public_ip"]["ip"].as_str().filter(|s| !s.is_empty()) {
                        println!("public IP : {ip}");
                    }
                }
                Ok(0)
            } else {
                Err(data["error"]
                    .as_str()
                    .or_else(|| data["message"].as_str())
                    .unwrap_or("cooldown release failed")
                    .to_string())
            }
        }
        "proxy-auto" => {
            let sub = args.get(1).map(|s| s.as_str()).unwrap_or("status");
            match sub {
                "status" => {
                    let data = call("GET", "/api/proxy", None)?;
                    let rot = &data["rotation"];
                    let enabled = rot["enabled"].as_bool().unwrap_or(false);
                    let secs = rot["interval_secs"].as_u64().unwrap_or(0);
                    let interval = if secs % 60 == 0 && secs >= 60 {
                        format!("{} min", secs / 60)
                    } else {
                        format!("{secs}s")
                    };
                    println!(
                        "auto-rotation : {}",
                        if enabled { "ON" } else { "OFF" }
                    );
                    println!("interval      : {interval}");
                    println!(
                        "busy          : {}",
                        if rot["busy"].as_bool().unwrap_or(false) { "yes" } else { "no" }
                    );
                    let next_at = rot["next_at"].as_i64().unwrap_or(0);
                    if enabled && next_at > 0 {
                        let in_secs = (next_at - rethink_core::util::now_secs()).max(0);
                        println!("next rotation : in {in_secs}s");
                    } else {
                        println!("next rotation : not scheduled");
                    }
                    let last_at = rot["last_at"].as_i64().unwrap_or(0);
                    if last_at > 0 {
                        println!("last attempt  : {last_at}");
                    }
                    if let Some(p) = rot["last_profile"].as_str().filter(|s| !s.is_empty()) {
                        println!("last profile  : {p}");
                    }
                    if let Some(ip) = rot["last_ip"].as_str().filter(|s| !s.is_empty()) {
                        println!("last IP       : {ip}");
                    }
                    if let Some(err) = rot["last_error"].as_str().filter(|s| !s.is_empty()) {
                        println!("last error    : {err}");
                    }
                    println!(
                        "profiles      : {}",
                        data["profile_count"].as_u64().unwrap_or(0)
                    );
                    Ok(0)
                }
                "on" | "off" => {
                    const MAX_SECS: u64 = 30 * 24 * 3600;
                    let mut payload = serde_json::Map::new();
                    payload.insert("enabled".into(), json!(sub == "on"));
                    let mut i = 2;
                    while i < args.len() {
                        match args[i].as_str() {
                            "--every-min" => {
                                i += 1;
                                let raw = get(args, i)?;
                                let mins: u64 = raw
                                    .parse()
                                    .map_err(|_| "every-min must be a whole number of minutes".to_string())?;
                                if mins == 0 || mins * 60 > MAX_SECS {
                                    return Err("every-min must be between 1 and 43200".into());
                                }
                                payload.insert("interval_minutes".into(), json!(mins));
                            }
                            "--every-sec" => {
                                i += 1;
                                let raw = get(args, i)?;
                                let secs: u64 = raw
                                    .parse()
                                    .map_err(|_| "every-sec must be a whole number of seconds".to_string())?;
                                if secs == 0 || secs > MAX_SECS {
                                    return Err(format!("every-sec must be between 1 and {MAX_SECS}"));
                                }
                                payload.insert("interval_secs".into(), json!(secs));
                            }
                            other => return Err(format!("unexpected argument: {other}")),
                        }
                        i += 1;
                    }
                    let data = call(
                        "POST",
                        "/api/proxy/rotation",
                        Some(&Value::Object(payload)),
                    )?;
                    if data["ok"].as_bool().unwrap_or(false) {
                        println!(
                            "{}",
                            data["message"]
                                .as_str()
                                .unwrap_or("auto-rotation updated")
                        );
                        Ok(0)
                    } else {
                        Err(data["error"]
                            .as_str()
                            .unwrap_or("auto-rotation update failed")
                            .to_string())
                    }
                }
                other => Err(format!(
                    "unknown proxy-auto command: {other} (use on|off|status)"
                )),
            }
        }
        "log" => {
            let mut limit = 20usize;
            let mut i = 1;
            while i < args.len() {
                if args[i] == "-n" {
                    i += 1;
                    if let Some(v) = args.get(i) {
                        limit = v.parse().unwrap_or(20);
                    }
                }
                i += 1;
            }
            let data = call("GET", "/api/dns", None)?;
            for entry in data["log"].as_array().cloned().unwrap_or_default().iter().take(limit) {
                let flag = if entry["blocked"].as_bool().unwrap_or(false) { "BLOCK" } else { "allow" };
                println!(
                    "{}  {:<5} {:<5} {}  {}",
                    entry["t"].as_i64().unwrap_or(0),
                    flag,
                    entry["type"].as_str().unwrap_or("?"),
                    entry["name"].as_str().unwrap_or("?"),
                    entry["reason"].as_str().unwrap_or("")
                );
            }
            Ok(0)
        }
        "bypass" => {
            let sub = args.get(1).map(|s| s.as_str()).unwrap_or("status");
            match sub {
                "status" => {
                    let data = call("GET", "/api/bypass", None)?;
                    print_bypass(&data);
                    Ok(0)
                }
                "on" => {
                    let data = call_timeout("POST", "/api/bypass/activate", Some(&json!({})), Duration::from_secs(120))?;
                    println!("bypass profile: {}", if data["active"].as_bool().unwrap_or(false) { "ON" } else { "OFF" });
                    print_bypass(&data);
                    Ok(0)
                }
                "off" => {
                    let data = call("POST", "/api/bypass/disable", Some(&json!({})))?;
                    println!("bypass profile: {}", if data["active"].as_bool().unwrap_or(false) { "ON" } else { "OFF" });
                    if let Some(msg) = data["message"].as_str() {
                        println!("{msg}");
                    }
                    Ok(0)
                }
                "probe" => {
                    let full = args.iter().any(|a| a == "--full");
                    let apply = args.iter().any(|a| a == "--apply");
                    let data = call_timeout(
                        "POST",
                        "/api/bypass/probe",
                        Some(&json!({"full": full, "apply": apply})),
                        Duration::from_secs(120),
                    )?;
                    print_bypass(&data);
                    Ok(0)
                }
                "activate" => {
                    let data = call_timeout("POST", "/api/bypass/activate", Some(&json!({})), Duration::from_secs(120))?;
                    println!("bypass activated");
                    print_bypass(&data);
                    Ok(0)
                }
                "set" => {
                    let key = get(args, 2)?;
                    let value = get(args, 3)?;
                    let parsed: Value = match key {
                        "auto_select" | "probe_on_start" | "enabled" => json!(value == "true" || value == "1" || value == "on"),
                        _ => json!(value),
                    };
                    let mut map = HashMap::new();
                    map.insert(key, parsed);
                    let mut obj = serde_json::Map::new();
                    for (k, v) in map {
                        obj.insert(k.to_string(), v);
                    }
                    let data = call("POST", "/api/bypass", Some(&Value::Object(obj)))?;
                    println!("bypass updated");
                    print_bypass(&data);
                    Ok(0)
                }
                other => Err(format!("unknown bypass command: {other}")),
            }
        }
        other => Err(format!("unknown command: {other} (try `rethinkctl --help`)")),
    }
}

fn print_bypass(data: &Value) {
    let cfg = &data["config"];
    println!("bypass enabled : {}", data["active"].as_bool().unwrap_or(false));
    println!(
        "prefer         : {}  provider {}",
        cfg["prefer"].as_str().unwrap_or("?"),
        cfg["provider"].as_str().unwrap_or("?")
    );
    println!("last selected  : {}", cfg["last_selected"].as_str().unwrap_or("—"));
    println!(
        "encrypted DNS  : {} {}",
        data["dns_upstream"]["type"].as_str().unwrap_or("?"),
        data["dns_upstream"]["url"].as_str().unwrap_or("")
    );
    let probes = data["probes"].as_array().cloned().unwrap_or_default();
    if !probes.is_empty() {
        println!("probes:");
        for probe in probes {
            let mark = if probe["ok"].as_bool().unwrap_or(false) { "OK " } else { "ERR" };
            let detail = if probe["ok"].as_bool().unwrap_or(false) {
                format!("{} ms", probe["latency_ms"].as_f64().unwrap_or(0.0))
            } else {
                probe["error"].as_str().unwrap_or("failed").to_string()
            };
            println!(
                "  [{mark}] {:<5} {:<12} {}  {}",
                probe["kind"].as_str().unwrap_or("?"),
                probe["provider"].as_str().unwrap_or("?"),
                probe["url"].as_str().unwrap_or("?"),
                detail
            );
        }
    }
    if let Some(selected) = data["selected"].as_object() {
        println!(
            "selected       : {} {}",
            selected.get("kind").and_then(|v| v.as_str()).unwrap_or("?"),
            selected.get("url").and_then(|v| v.as_str()).unwrap_or("?")
        );
    }
}

fn which(name: &str) -> Option<std::path::PathBuf> {
    let paths = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&paths) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Open a URL in the platform's default browser (only when a desktop session
/// looks available — never from a headless shell/test).
fn open_in_browser(url: &str) {
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some() {
            let _ = std::process::Command::new("xdg-open").arg(url).spawn();
        }
    }
    #[cfg(all(unix, not(target_os = "linux"), not(target_os = "macos")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(url).spawn();
    }
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("cmd").args(["/C", "start", "", url]).spawn();
    }
}

fn find_rethinkd() -> Option<std::path::PathBuf> {
    let exe = format!("rethinkd{}", std::env::consts::EXE_SUFFIX);
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(path) = std::env::var("RETHINK_RETHINKD") {
        if !path.trim().is_empty() {
            candidates.push(std::path::PathBuf::from(path));
        }
    }
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(dir) = exe_path.parent() {
            candidates.push(dir.join(&exe));
        }
    }
    candidates.push(std::path::PathBuf::from("/usr/bin").join(&exe));
    candidates.push(std::path::PathBuf::from("/usr/local/bin").join(&exe));
    candidates.into_iter().find(|p| p.is_file())
}

/// Restore the traditional Unix SIGPIPE disposition so piping CLI output
/// into `head` or `grep -q` ends cleanly instead of panicking on EPIPE.
#[cfg(unix)]
fn restore_sigpipe() {
    extern "C" {
        fn signal(signum: i32, handler: usize) -> usize;
    }
    unsafe {
        signal(13, 0);
    }
}

#[cfg(not(unix))]
fn restore_sigpipe() {}

fn main() {
    restore_sigpipe();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!("rethinkctl: {err}");
            std::process::exit(1);
        }
    }
}
