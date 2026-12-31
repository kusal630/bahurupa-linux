//! CLI parity tests against a live dry-run daemon.

use serde_json::json;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const CTL: &str = env!("CARGO_BIN_EXE_rethinkctl");
static FIXTURE_COUNTER: AtomicU64 = AtomicU64::new(0);

fn free_port() -> u16 {
    TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port()
}

fn daemon_binary() -> Option<PathBuf> {
    let path = Path::new(CTL)
        .parent()?
        .join(format!("rethinkd{}", std::env::consts::EXE_SUFFIX));
    if path.exists() { Some(path) } else { None }
}

struct Fixture {
    child: Child,
    dir: PathBuf,
    port: u16,
    config: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        std::fs::remove_dir_all(&self.dir).ok();
    }
}

impl Fixture {
    fn start() -> Option<Self> {
        let bin = daemon_binary()?;
        let n = FIXTURE_COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "rethinkctl-test-{}-{}-{n}",
            std::process::id(),
            rethink_core::config::now_secs()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let port = free_port();
        let dns_port = free_port();
        let proxy_port = free_port();
        let config = dir.join("config.json");
        std::fs::write(
            &config,
            serde_json::to_string(&json!({
                "settings": {"listen": format!("127.0.0.1:{port}")},
                "dns": {"listen": [format!("127.0.0.1:{dns_port}")]},
                "proxy": {"local_port": proxy_port},
            }))
            .unwrap(),
        )
        .unwrap();
        let log = std::fs::File::create(dir.join("daemon.log")).unwrap();
        let child = Command::new(&bin)
            .arg("--dry-run")
            .arg("--config")
            .arg(&config)
            .env("RETHINK_CONFIG", &config)
            .stdout(Stdio::null())
            .stderr(Stdio::from(log))
            .spawn()
            .ok()?;
        let mut fx = Fixture { child, dir, port, config };
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if ConfigToken::present(&fx.dir) && TcpStream::connect(("127.0.0.1", port)).is_ok() {
                break;
            }
            if let Ok(Some(status)) = fx.child.try_wait() {
                panic!("daemon exited early: {status}");
            }
            if Instant::now() > deadline {
                let log = std::fs::read_to_string(fx.dir.join("daemon.log")).unwrap_or_default();
                panic!("daemon did not start: {log}");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Some(fx)
    }

    fn ctl(&self, args: &[&str]) -> Output {
        Command::new(CTL)
            .args(args)
            .env("RETHINK_CONFIG", &self.config)
            .output()
            .expect("run rethinkctl")
    }

    fn ctl_ok(&self, args: &[&str]) -> String {
        let out = self.ctl(args);
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "rethinkctl {:?} failed:\n{text}", args);
        text
    }

    fn api(&self, method: &str, path: &str, body: Option<&serde_json::Value>) -> (u16, serde_json::Value) {
        let token = std::fs::read_to_string(self.dir.join("token")).unwrap_or_default();
        let token = token.trim();
        let payload = body.map(|b| serde_json::to_vec(b).unwrap()).unwrap_or_default();
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: x\r\nX-Auth-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        stream.write_all(req.as_bytes()).unwrap();
        stream.write_all(&payload).unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).unwrap();
        let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8_lossy(&raw[..split]).to_string();
        let status: u16 = head.split_whitespace().nth(1).unwrap().parse().unwrap();
        let value = serde_json::from_slice(&raw[split + 4..]).unwrap_or(serde_json::Value::Null);
        (status, value)
    }
}

struct ConfigToken;
impl ConfigToken {
    fn present(dir: &Path) -> bool {
        std::fs::read_to_string(dir.join("token"))
            .map(|t| !t.trim().is_empty())
            .unwrap_or(false)
    }
}

fn spawn_ip_proxy(ip: &'static str) -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut client = stream;
                let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while head.len() < 16384 {
                    match client.read(&mut b) {
                        Ok(0) => return,
                        Ok(_) => {
                            head.push(b[0]);
                            if head.ends_with(b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => return,
                    }
                }
                if client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .is_err()
                {
                    return;
                }
                let _ = client.set_read_timeout(Some(Duration::from_millis(500)));
                let mut get = Vec::new();
                let mut buf = [0u8; 512];
                loop {
                    match client.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            get.extend_from_slice(&buf[..n]);
                            if get.windows(4).any(|w| w == b"\r\n\r\n") || get.len() > 4096 {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let body = format!("{ip}\n");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = client.write_all(resp.as_bytes());
                let _ = client.flush();
                let _ = client.shutdown(std::net::Shutdown::Write);
            });
        }
    });
    port
}

#[test]
fn cli_without_daemon_reports_connection_errors() {
    let dir = std::env::temp_dir().join(format!("rethinkctl-nodaemon-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("config.json");
    // Point at a port nothing listens on.
    let port = free_port();
    std::fs::write(&cfg, format!("{{\"settings\":{{\"listen\":\"127.0.0.1:{port}\"}}}}")).unwrap();
    let out = Command::new(CTL)
        .arg("status")
        .env("RETHINK_CONFIG", &cfg)
        .env_remove("RETHINK_TOKEN")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).starts_with("rethinkctl:"));
    // Help and version-ish commands don't need a daemon.
    let help = Command::new(CTL).arg("--help").output().unwrap();
    assert!(help.status.success());
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(text.contains("bypass activate"));
    assert!(text.contains("proxy-set"));
    let unknown = Command::new(CTL).arg("frobnicate").output().unwrap();
    assert!(!unknown.status.success());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn cli_commands_against_live_daemon() {
    let Some(fx) = Fixture::start() else {
        eprintln!("skipping: sibling rethinkd binary not built");
        return;
    };

    // status (explicit and default)
    let out = fx.ctl(&[]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("protection : ON"));
    assert!(fx.ctl_ok(&["status"]).contains("rethinkd 0.11.0"));

    // on/off
    assert!(fx.ctl_ok(&["off"]).contains("protection disabled"));
    assert!(fx.ctl_ok(&["status"]).contains("protection : OFF"));
    assert!(fx.ctl_ok(&["on"]).contains("protection enabled"));

    // block / allow / test / unblock
    assert!(fx.ctl_ok(&["block", "ctl.test"]).contains("blocked ctl.test"));
    let out = fx.ctl_ok(&["test", "x.ctl.test"]);
    assert!(out.contains("BLOCKED"), "{out}");
    assert!(fx.ctl_ok(&["allow", "ctl.test"]).contains("allowed ctl.test"));
    let out = fx.ctl_ok(&["test", "ctl.test"]);
    assert!(out.contains("allowed"), "{out}");
    assert!(fx.ctl_ok(&["unblock", "ctl.test"]).contains("removed rule"));
    let missing = fx.ctl(&["block"]);
    assert!(!missing.status.success());

    // wildcard rules, rewrites, QUIC/IP denylist and usage commands
    assert!(fx.ctl_ok(&["block", "*.ctlwild.test"]).contains("blocked *.ctlwild.test"));
    let out = fx.ctl_ok(&["test", "x.ctlwild.test"]);
    assert!(out.contains("BLOCKED"), "{out}");
    assert!(fx.ctl_ok(&["unblock", "*.ctlwild.test"]).contains("removed rule"));
    assert!(fx.ctl_ok(&["rewrite", "printer.lan", "192.0.2.55"]).contains("rewrite printer.lan -> 192.0.2.55"));
    let out = fx.ctl_ok(&["rewrite", "list"]);
    assert!(out.contains("printer.lan -> 192.0.2.55"), "{out}");
    assert!(fx.ctl_ok(&["unrewrite", "printer.lan"]).contains("removed rewrite"));
    assert!(fx.ctl_ok(&["quic", "on"]).contains("QUIC block: on"));
    assert!(fx.ctl_ok(&["quic", "status"]).contains("QUIC block: on"));
    assert!(fx.ctl_ok(&["quic", "off"]).contains("QUIC block: off"));
    assert!(fx.ctl_ok(&["ipblock", "add", "203.0.113.0/24"]).contains("ipblock add 203.0.113.0/24"));
    assert!(fx.ctl_ok(&["ipblock", "list"]).contains("203.0.113.0/24"));
    assert!(fx.ctl_ok(&["ipblock", "remove", "203.0.113.0/24"]).contains("ipblock remove 203.0.113.0/24"));
    let out = fx.ctl_ok(&["app", "usage"]);
    assert!(out.contains("iptables"), "{out}");
    let out = fx.ctl_ok(&["root-autostart", "status"]);
    assert!(out.contains("root service:"), "{out}");

    // app rules
    let out = fx.ctl_ok(&["app", "list"]);
    assert!(out.contains("policy:"), "{out}");
    assert!(fx.ctl_ok(&["app", "block", "4242"]).contains("app uid 4242: block"));
    let (_, status) = fx.api("GET", "/api/status", None);
    assert_eq!(status["firewall"]["apps_blocked"], 1);
    assert!(fx.ctl_ok(&["app", "allow", "4242"]).contains("app uid 4242: allow"));
    assert!(fx.ctl_ok(&["app", "reset", "4242"]).contains("app uid 4242: reset"));
    assert!(!fx.ctl(&["app", "block", "notanumber"]).status.success());

    // policy
    assert!(fx.ctl_ok(&["set-policy", "block"]).contains("default policy: block"));
    let (_, s) = fx.api("GET", "/api/status", None);
    assert_eq!(s["firewall"]["policy"], "block");
    assert!(fx.ctl_ok(&["set-policy", "allow"]).contains("default policy: allow"));
    assert!(!fx.ctl(&["set-policy", "sideways"]).status.success());

    // blocklists
    let list = fx.ctl_ok(&["list"]);
    assert!(list.contains("total:"), "{list}");
    assert!(list.contains("ads"), "{list}");

    // dns / upstream / blockmode / mode
    assert!(fx.ctl_ok(&["dns"]).contains("upstream :"));
    assert!(fx.ctl_ok(&["upstream", "doh", "https://dns.example/dns-query"])
        .contains("upstream set to doh https://dns.example/dns-query"));
    let (_, s) = fx.api("GET", "/api/status", None);
    assert_eq!(s["dns"]["upstream_url"], "https://dns.example/dns-query");
    assert!(!fx.ctl(&["upstream", "voodoo"]).status.success());
    assert!(fx.ctl_ok(&["upstream", "system"]).contains("upstream set to system"));
    assert!(fx.ctl_ok(&["blockmode", "refused"]).contains("block mode: refused"));
    assert!(fx.ctl_ok(&["blockmode"]).contains("block mode: refused"));
    assert!(!fx.ctl(&["blockmode", "explode"]).status.success());
    fx.ctl_ok(&["blockmode", "sinkhole"]);
    assert!(fx.ctl_ok(&["mode", "dns"]).contains("mode: dns"));
    assert!(fx.ctl_ok(&["mode"]).contains("mode: dns"));
    assert!(!fx.ctl(&["mode", "sideways"]).status.success());
    fx.ctl_ok(&["mode", "both"]);

    // proxy
    let out = fx.ctl_ok(&["proxy"]);
    assert!(out.contains("\"password_set\": false"), "{out}");
    assert!(fx.ctl_ok(&["proxy-set", "https", "127.0.0.1", "8443", "alice"])
        .contains("proxy set: https://127.0.0.1:8443"));
    let (_, px) = fx.api("GET", "/api/proxy", None);
    assert_eq!(px["type"], "https");
    assert_eq!(px["username"], "alice");
    assert!(!fx.ctl(&["proxy-set", "bogus", "h", "1"]).status.success());
    // proxy-on requires host+port set; 127.0.0.1:8443 is set, but binding works even if connect fails.
    let out = fx.ctl_ok(&["proxy-on"]);
    assert!(out.contains("proxy enabled"));
    let out = fx.ctl_ok(&["proxy-off"]);
    assert!(out.contains("proxy disabled"));

    // proxy import / use / test / remove
    let p1 = free_port();
    let p2 = free_port();
    let list_path = fx.dir.join("proxies.txt");
    std::fs::write(
        &list_path,
        format!("http://alice:secret@127.0.0.1:{p1}#Office%20HTTP\nsocks5://127.0.0.1:{p2}\n"),
    )
    .unwrap();
    let out = fx.ctl_ok(&["proxy-import", list_path.to_str().unwrap(), "--activate"]);
    assert!(out.contains("imported 2 proxies"), "{out}");
    assert!(out.contains("Office HTTP"), "{out}");
    assert!(out.contains("*ACTIVE*"), "{out}");
    let out = fx.ctl_ok(&["proxy-use", "1"]);
    assert!(out.contains(&format!("using socks5://127.0.0.1:{p2}")), "{out}");
    // No proxy is listening on p2, so the tunnel test must fail honestly.
    let failed = fx.ctl(&["proxy-test", "127.0.0.1:1", "--index", "0"]);
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("rethinkctl:"));
    let out = fx.ctl_ok(&["proxy-remove", "0"]);
    assert!(out.contains("removed profile 0 (1 remaining)"), "{out}");
    let out = fx.ctl_ok(&["proxy"]);
    assert!(out.contains("\"profile_count\": 1"), "{out}");
    assert!(!out.contains("secret"), "{out}");

    // WireGuard .conf import (inactive; helper not needed until activation).
    const WG_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let wg_path = fx.dir.join("ProtonVPN_NL-Amsterdam.conf");
    std::fs::write(
        &wg_path,
        format!(
            "[Interface]\nPrivateKey = {WG_KEY}\nAddress = 10.2.0.2/32\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = {WG_KEY}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = vpn.example.com:51820\n"
        ),
    )
    .unwrap();
    let out = fx.ctl_ok(&["proxy-import-wg", wg_path.to_str().unwrap()]);
    assert!(out.contains("imported WireGuard profile"), "{out}");
    assert!(out.contains("ProtonVPN_NL-Amsterdam"), "{out}");
    assert!(out.contains("(NL)"), "{out}");
    assert!(out.contains("vpn.example.com:51820"), "{out}");
    assert!(!out.contains(WG_KEY), "{out}");
    assert!(!out.contains("PrivateKey"), "{out}");
    let (_, px) = fx.api("GET", "/api/proxy", None);
    assert_eq!(px["profile_count"], 2);
    assert_eq!(px["profiles"][1]["wireguard"], true);
    assert_eq!(px["profiles"][1]["country"], "NL");
    let (_, cfg_json) = fx.api("GET", "/api/config", None);
    assert!(!cfg_json.to_string().contains(WG_KEY));

    // log
    assert!(fx.ctl(&["log", "-n", "5"]).status.success());

    // bypass status and config update (no network probe)
    let out = fx.ctl_ok(&["bypass"]);
    assert!(out.contains("bypass enabled"), "{out}");
    assert!(out.contains("prefer"), "{out}");
    let out = fx.ctl_ok(&["bypass", "set", "prefer", "dot"]);
    assert!(out.contains("prefer         : dot"), "{out}");
    let out = fx.ctl_ok(&["bypass", "set", "provider", "google"]);
    assert!(out.contains("provider google"), "{out}");
    assert!(!fx.ctl(&["bypass", "set", "prefer", "bogus"]).status.success());
    let out = fx.ctl_ok(&["bypass", "off"]);
    assert!(out.contains("bypass profile: OFF"), "{out}");
    let (_, bp) = fx.api("GET", "/api/bypass", None);
    assert_eq!(bp["active"], false);

    // ui & token
    let ui = fx.ctl_ok(&["ui"]);
    assert!(ui.contains(&format!("127.0.0.1:{}", fx.port)), "{ui}");
    assert!(ui.contains("?token="), "{ui}");
    let old_token = std::fs::read_to_string(fx.dir.join("token")).unwrap().trim().to_string();
    let rotated = fx.ctl_ok(&["token", "--rotate"]);
    assert!(rotated.contains("token rotated"), "{rotated}");
    let new_token = std::fs::read_to_string(fx.dir.join("token")).unwrap().trim().to_string();
    assert_ne!(old_token, new_token);
    // New token is accepted by the daemon immediately (read from disk per request).
    let out = fx.ctl_ok(&["status"]);
    assert!(out.contains("protection : ON"), "{out}");
}

#[test]
fn cli_setup_and_autostart_help_do_not_run_commands() {
    let dir = std::env::temp_dir().join(format!(
        "rethinkctl-help-{}-{}",
        std::process::id(),
        rethink_core::config::now_secs()
    ));
    let home = dir.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let cfg = dir.join("config.json");
    for args in [
        &["setup", "--help"][..],
        &["setup", "-h"][..],
        &["autostart", "--help"][..],
        &["autostart", "-h"][..],
    ] {
        let out = Command::new(CTL)
            .args(args)
            .env("RETHINK_CONFIG", &cfg)
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", home.join(".config"))
            .env_remove("RETHINK_TOKEN")
            .output()
            .expect("run rethinkctl");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "{args:?} failed:\n{text}");
        assert!(text.contains("USAGE"), "{args:?}:\n{text}");
        if args[0] == "setup" {
            assert!(text.contains("rethinkctl setup"), "{args:?}:\n{text}");
        } else {
            assert!(text.contains("rethinkctl autostart"), "{args:?}:\n{text}");
        }
        assert!(!text.contains("Requesting administrator"), "{args:?}:\n{text}");
        // Help must never create a config, unit file or desktop entry.
        assert!(!cfg.exists(), "{args:?} created config");
    }
    assert!(!home.join(".config/systemd/user/rethinkd.service").exists());
    assert!(!home.join(".config/autostart/rethink-root-daemon.desktop").exists());
    // --help is also listed in the usage text for the new rotation commands.
    let help = Command::new(CTL).arg("--help").output().unwrap();
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(help_text.contains("proxy-ip"), "{help_text}");
    assert!(help_text.contains("proxy-check-ips"), "{help_text}");
    assert!(help_text.contains("proxy-rotate"), "{help_text}");
    assert!(help_text.contains("proxy-auto"), "{help_text}");
    assert!(help_text.contains("proxy-release"), "{help_text}");
    assert!(help_text.contains("proxy-import-wg"), "{help_text}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn cli_proxy_ip_rotate_and_auto_commands() {
    let Some(fx) = Fixture::start() else {
        eprintln!("skipping: sibling rethinkd binary not built");
        return;
    };
    let local = free_port();
    let (status, _) = fx.api(
        "POST",
        "/api/proxy",
        Some(&json!({"local_port": local, "enabled": false})),
    );
    assert_eq!(status, 200);
    let port_a = spawn_ip_proxy("1.2.3.4");
    let port_b = spawn_ip_proxy("5.6.7.8");
    let text = format!("http://127.0.0.1:{port_a}#Alpha\nhttp://127.0.0.1:{port_b}#Beta\n");
    let (status, imported) = fx.api(
        "POST",
        "/api/proxy/import",
        Some(&json!({"text": text, "activate": true})),
    );
    assert_eq!(status, 200, "{imported}");

    // proxy-ip reports the observed exit IP through the active proxy.
    let out = fx.ctl_ok(&["proxy-ip"]);
    assert!(out.contains("1.2.3.4"), "{out}");
    assert!(out.contains("via       : proxy"), "{out}");
    assert!(out.contains(&format!("http://127.0.0.1:{port_a}")), "{out}");

    // proxy-check-ips lists each saved profile's observed public IP.
    let out = fx.ctl_ok(&["proxy-check-ips"]);
    assert!(out.contains("2 checked, 2 distinct, 0 failed"), "{out}");
    assert!(out.contains("public IP 1.2.3.4"), "{out}");
    assert!(out.contains("public IP 5.6.7.8"), "{out}");

    // proxy-auto status shows the default schedule.
    let out = fx.ctl_ok(&["proxy-auto", "status"]);
    assert!(out.contains("auto-rotation : OFF"), "{out}");
    assert!(out.contains("interval      : 30 min"), "{out}");
    assert!(out.contains("profiles      : 2"), "{out}");

    // Numbers and subcommands are validated before any API call.
    for bad in [
        vec!["proxy-auto", "on", "--every-min", "abc"],
        vec!["proxy-auto", "on", "--every-min", "0"],
        vec!["proxy-auto", "on", "--every-sec", "0"],
        vec!["proxy-auto", "on", "--every-sec", "99999999999"],
        vec!["proxy-auto", "sideways"],
    ] {
        let out = fx.ctl(&bad);
        assert!(!out.status.success(), "{bad:?} should fail");
        assert!(
            String::from_utf8_lossy(&out.stderr).starts_with("rethinkctl:"),
            "{bad:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Enable with --every-min 2 and verify persisted schedule.
    let out = fx.ctl_ok(&["proxy-auto", "on", "--every-min", "2"]);
    assert!(out.contains("2 min"), "{out}");
    let (_, px) = fx.api("GET", "/api/proxy", None);
    assert_eq!(px["rotation"]["enabled"], true);
    assert_eq!(px["rotation"]["interval_secs"], 120);
    assert!(px["rotation"]["next_at"].as_i64().unwrap() > 0);
    let out = fx.ctl_ok(&["proxy-auto", "status"]);
    assert!(out.contains("auto-rotation : ON"), "{out}");
    assert!(out.contains("interval      : 2 min"), "{out}");
    assert!(out.contains("next rotation : in "), "{out}");

    // Change the interval in seconds.
    let out = fx.ctl_ok(&["proxy-auto", "on", "--every-sec", "45"]);
    assert!(out.contains("45s"), "{out}");
    let (_, px) = fx.api("GET", "/api/proxy", None);
    assert_eq!(px["rotation"]["interval_secs"], 45);

    // Manual rotation verifies profile 1 and prints attempts.
    let out = fx.ctl_ok(&["proxy-rotate"]);
    assert!(out.contains("Rotated to Beta"), "{out}");
    assert!(out.contains("5.6.7.8"), "{out}");
    assert!(out.contains("attempts : 1"), "{out}");
    let (_, px) = fx.api("GET", "/api/proxy", None);
    assert_eq!(px["rotation"]["last_ip"], "5.6.7.8");
    assert_eq!(px["rotation"]["last_profile"], "Beta");

    // Release the Alpha IP that is in cooldown and switch to it immediately.
    let (_, px) = fx.api("GET", "/api/proxy", None);
    let history = px["rotation"]["history"].as_array().cloned().unwrap_or_default();
    let alpha = history
        .iter()
        .find(|h| h["ip"] == "1.2.3.4")
        .expect("Alpha in rotation history");
    let alpha_profile = alpha["profile"].as_str().unwrap_or("Alpha").to_string();
    let out = fx.ctl_ok(&["proxy-release", "1.2.3.4", "--use"]);
    assert!(out.contains("Released cooldown"), "{out}");
    assert!(out.contains("switched to Alpha"), "{out}");
    assert!(out.contains("1.2.3.4"), "{out}");
    let (_, px) = fx.api("GET", "/api/proxy", None);
    assert_eq!(px["profiles"][0]["active"], true);
    assert_eq!(px["rotation"]["last_ip"], "5.6.7.8");
    // Release by profile name without switching, then clear all cooldowns.
    let out = fx.ctl_ok(&["proxy-release", &alpha_profile]);
    assert!(out.contains("Released") || out.contains("No matching"), "{out}");
    let out = fx.ctl_ok(&["proxy-release", "--all"]);
    assert!(out.contains("Cleared all"), "{out}");
    let (_, px) = fx.api("GET", "/api/proxy", None);
    assert!(px["rotation"]["history"].as_array().unwrap().is_empty());
    let missing = fx.ctl(&["proxy-release"]);
    assert!(!missing.status.success());
    // Disable auto-rotation.
    let out = fx.ctl_ok(&["proxy-auto", "off"]);
    assert!(out.contains("Auto-rotation disabled"), "{out}");
    let (_, px) = fx.api("GET", "/api/proxy", None);
    assert_eq!(px["rotation"]["enabled"], false);
    assert_eq!(px["rotation"]["next_at"], 0);

    // A dead proxy makes proxy-ip fail non-zero with a clear error.
    let dead = free_port();
    let (status, _) = fx.api(
        "POST",
        "/api/proxy",
        Some(&json!({"type": "http", "host": "127.0.0.1", "port": dead, "enabled": true})),
    );
    assert_eq!(status, 200);
    let failed = fx.ctl(&["proxy-ip"]);
    assert!(!failed.status.success());
    assert!(
        String::from_utf8_lossy(&failed.stderr).starts_with("rethinkctl:"),
        "{}",
        String::from_utf8_lossy(&failed.stderr)
    );
}
