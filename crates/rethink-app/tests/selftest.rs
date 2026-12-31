//! Headless tests for rethink-app: never opens a window.

use serde_json::json;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const APP: &str = env!("CARGO_BIN_EXE_rethink-app");

fn free_port() -> u16 {
    TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port()
}

fn daemon_binary() -> Option<PathBuf> {
    let path = Path::new(APP)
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
        let dir = std::env::temp_dir().join(format!(
            "rethink-app-test-{}-{}",
            std::process::id(),
            rethink_core::config::now_secs()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let port = free_port();
        let dns_port = free_port();
        let config = dir.join("config.json");
        std::fs::write(
            &config,
            serde_json::to_string(&json!({
                "settings": {"listen": format!("127.0.0.1:{port}")},
                "dns": {"listen": [format!("127.0.0.1:{dns_port}")]},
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
            let has_token = std::fs::read_to_string(fx.dir.join("token"))
                .map(|t| !t.trim().is_empty())
                .unwrap_or(false);
            if has_token && TcpStream::connect(("127.0.0.1", port)).is_ok() {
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

    fn app(&self, args: &[&str]) -> Output {
        Command::new(APP)
            .args(args)
            .env("RETHINK_CONFIG", &self.config)
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .output()
            .expect("run rethink-app")
    }
}

#[test]
fn help_and_version_do_not_need_a_display() {
    let help = Command::new(APP).arg("--help").output().unwrap();
    assert!(help.status.success());
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(text.contains("--selftest"));
    assert!(text.contains("--ui"));
    let version = Command::new(APP).arg("--version").output().unwrap();
    assert!(version.status.success());
    assert!(String::from_utf8_lossy(&version.stdout).starts_with("rethink-app 0.11.0"));
    let unknown = Command::new(APP).arg("--nope").output().unwrap();
    assert!(!unknown.status.success());
}

#[test]
fn selftest_reports_offline_when_daemon_is_down() {
    let dir = std::env::temp_dir().join(format!("rethink-app-offline-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("config.json");
    let port = free_port();
    std::fs::write(&cfg, format!("{{\"settings\":{{\"listen\":\"127.0.0.1:{port}\"}}}}")).unwrap();
    let out = Command::new(APP)
        .args(["--selftest", "1"])
        .env("RETHINK_CONFIG", &cfg)
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "{text}");
    assert!(text.contains("connected=false"), "{text}");
    assert!(!text.contains("connected=true"), "{text}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn selftest_against_live_daemon_is_headless_and_complete() {
    let Some(fx) = Fixture::start() else {
        eprintln!("skipping: sibling rethinkd binary not built");
        return;
    };
    let out = fx.app(&["--selftest", "5"]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "selftest failed:\n{text}");
    assert!(text.contains("connected=true"), "{text}");
    assert!(text.contains("version=0.11.0"), "{text}");
    assert!(text.contains("protected=true"), "{text}");
    assert!(
        text.contains("pages=about,applications,bypass,configure,dns,firewall,home,logs,proxy,stats"),
        "{text}"
    );
    assert!(text.contains("trunc=0"), "{text}");
    assert!(text.contains("keys=true/false"), "{text}");
    assert!(text.contains("errors=0"), "{text}");
    assert!(text.contains("cats="), "{text}");
    assert!(text.contains("series=60"), "{text}");

    // --ui prints the tokenized web UI URL and exits without opening a window.
    let out = fx.app(&["--ui"]);
    assert!(out.status.success());
    let url = String::from_utf8_lossy(&out.stdout);
    assert!(url.contains(&format!("http://127.0.0.1:{}", fx.port)), "{url}");
    assert!(url.contains("?token="), "{url}");
}
