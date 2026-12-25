//! rethinkd — NetFence daemon (Rust edition).

mod api;
mod daemon;
mod install;
mod lock;

use api::ApiServer;
use daemon::{Daemon, VERSION};
use rethink_core::config::ConfigStore;
use rethink_core::firewall::Firewall;
use rethink_core::util::{default_config_path, now_secs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_signal(_sig: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

fn install_signals() {
    // POSIX signal handlers only exist on Unix. On Windows the default console
    // handler terminates the process (the OS closes the sockets), which is fine
    // for a foreground daemon; run it under a service manager to keep it alive.
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGINT, handle_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, handle_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

fn usage() {
    eprintln!(
        "rethinkd {VERSION} — NetFence daemon\n\n\
         USAGE:\n    rethinkd [--config PATH] [--dry-run] [--verbose] [--version] [--help]\n    rethinkd --cleanup [--config PATH] [--dry-run]\n    rethinkd --install-system [--enable] [--dry-run] [--prefix PATH]\n    rethinkd --install-user-autostart [--enable] [--config PATH] [--dry-run]\n    rethinkd --service-autostart on|off|status [--dry-run]\n\n\
         OPTIONS:\n    --config PATH              Configuration file (default: $RETHINK_CONFIG, /etc/rethinkd/config.json for root, ~/.config/rethinkd/config.json)\n    --dry-run                  Never invoke iptables; with install flags only print the plan\n    --verbose                  Log API requests to stderr\n    --cleanup                  Remove rethink-root iptables/ip6tables jumps and chains (refuses while a daemon owns the config)\n    --install-system           Install binaries + system service (requires root / pkexec)\n    --install-user-autostart   Configure per-user login autostart (standard mode)\n    --service-autostart MODE   Enable/disable root system service boot autostart (needs root)\n    --enable                   Enable and start the service/autostart\n    --prefix PATH              Install prefix for --install-system (default /usr/local)\n    --version                  Print version and exit"
    );
}

/// Remove our own firewall jumps/chains. If a live daemon holds the config
/// lock, refuse so `--cleanup` can never tear down a running instance.
fn run_cleanup(config_path: &Path, dry_run: bool) -> i32 {
    let parent_exists = config_path
        .parent()
        .map(|p| p.as_os_str().is_empty() || p.exists())
        .unwrap_or(true);
    let _lock = if parent_exists {
        match lock::try_acquire(config_path) {
            Ok(lock::LockOutcome::Acquired(lock)) => Some(lock),
            Ok(lock::LockOutcome::Busy(msg)) => {
                println!("rethinkd: {msg}; firewall left untouched");
                return 0;
            }
            Err(err) => {
                eprintln!("rethinkd: cleanup lock failed: {err}");
                return 1;
            }
        }
    } else {
        None
    };
    if !dry_run && !Firewall::available() {
        eprintln!("rethinkd: firewall cleanup needs root or CAP_NET_ADMIN; nothing cleared");
        return 1;
    }
    let store = Arc::new(ConfigStore::new(config_path.to_path_buf(), None));
    let fw = Firewall::new(store, dry_run);
    match fw.clear() {
        Ok(steps) => {
            if dry_run {
                println!(
                    "rethinkd: cleanup plan (dry-run): would remove rethink-root iptables/ip6tables jumps and chains ({} rule steps)",
                    steps.len()
                );
            } else {
                println!("rethinkd: cleared rethink-root firewall redirects and chains");
            }
            0
        }
        Err(err) => {
            eprintln!("rethinkd: firewall cleanup failed: {err}");
            1
        }
    }
}

/// Clear any stale RETHINK_* rules from a previous crash/uninstall. Must only
/// be called after the per-config instance lock has been acquired.
fn clear_stale_firewall(config_path: &Path, dry_run: bool) {
    if !dry_run && !Firewall::available() {
        return;
    }
    let store = Arc::new(ConfigStore::new(config_path.to_path_buf(), None));
    let fw = Firewall::new(store, dry_run);
    if let Err(err) = fw.clear() {
        eprintln!("rethinkd: warning: could not clear stale firewall rules: {err}");
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut config: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut verbose = false;
    let mut install_system = false;
    let mut install_user = false;
    let mut enable = false;
    let mut cleanup = false;
    let mut service_autostart: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--install-system" => install_system = true,
            "--install-user-autostart" => install_user = true,
            "--enable" => enable = true,
            "--service-autostart" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("rethinkd: --service-autostart requires on|off|status");
                    std::process::exit(2);
                }
                service_autostart = Some(args[i].clone());
            }
            arg if arg.starts_with("--service-autostart=") => {
                service_autostart = Some(arg["--service-autostart=".len()..].to_string());
            }
            "--prefix" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("rethinkd: --prefix requires a path");
                    std::process::exit(2);
                }
                std::env::set_var("RETHINK_INSTALL_PREFIX", &args[i]);
            }
            arg if arg.starts_with("--prefix=") => {
                std::env::set_var("RETHINK_INSTALL_PREFIX", &arg["--prefix=".len()..]);
            }
            "--config" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("rethinkd: --config requires a path");
                    std::process::exit(2);
                }
                config = Some(PathBuf::from(&args[i]));
            }
            arg if arg.starts_with("--config=") => {
                config = Some(PathBuf::from(&arg["--config=".len()..]));
            }
            "--dry-run" => dry_run = true,
            "--verbose" => verbose = true,
            "--cleanup" => cleanup = true,
            "--version" | "-V" => {
                println!("rethinkd {VERSION}");
                return;
            }
            "--help" | "-h" => {
                usage();
                return;
            }
            other => {
                eprintln!("rethinkd: unknown argument: {other}");
                usage();
                std::process::exit(2);
            }
        }
        i += 1;
    }
    if let Some(action) = service_autostart {
        match action.as_str() {
            "status" => {
                match serde_json::to_string_pretty(&install::service_status_value()) {
                    Ok(text) => println!("{text}"),
                    Err(err) => eprintln!("rethinkd: {err}"),
                }
                return;
            }
            "on" | "off" => {
                let enable = action == "on";
                match install::set_system_service_autostart(enable, dry_run) {
                    Ok(msg) => {
                        println!("rethinkd: {msg}");
                        return;
                    }
                    Err(err) => {
                        eprintln!("rethinkd: {err}");
                        std::process::exit(1);
                    }
                }
            }
            other => {
                eprintln!("rethinkd: unknown --service-autostart action: {other} (use on|off|status)");
                std::process::exit(2);
            }
        }
    }
    if install_system {
        std::process::exit(install::install_system(enable, dry_run));
    }
    if install_user {
        let config_path = config.clone().unwrap_or_else(default_config_path);
        let bin = std::env::current_exe()
            .ok()
            .and_then(|p| p.canonicalize().ok())
            .unwrap_or_else(|| PathBuf::from("rethinkd"));
        match install::install_user_autostart(&bin, &config_path, enable, dry_run) {
            Ok(msg) => {
                println!("rethinkd: {msg}");
                std::process::exit(0);
            }
            Err(err) => {
                eprintln!("rethinkd: user autostart failed: {err}");
                std::process::exit(1);
            }
        }
    }
    let config_path = config.unwrap_or_else(default_config_path);
    if cleanup {
        std::process::exit(run_cleanup(&config_path, dry_run));
    }
    install_signals();

    let _instance_lock = match lock::try_acquire(&config_path) {
        Ok(lock::LockOutcome::Acquired(lock)) => lock,
        Ok(lock::LockOutcome::Busy(msg)) => {
            eprintln!("rethinkd: {msg}");
            std::process::exit(1);
        }
        Err(err) => {
            eprintln!("rethinkd: cannot acquire instance lock: {err}");
            std::process::exit(1);
        }
    };
    // We own the config lock, so any remaining RETHINK_* rules are stale from
    // a previous crash or uninstall. Remove them before starting listeners.
    clear_stale_firewall(&config_path, dry_run);

    let daemon = Daemon::new(config_path, dry_run, verbose);
    if let Err(err) = daemon.start() {
        eprintln!("rethinkd: failed to start: {err}");
        daemon.shutdown();
        std::process::exit(1);
    }
    let listen = daemon.cfg.with(|c| c.settings.listen.clone());
    let mut api = match ApiServer::start(daemon.clone(), &listen) {
        Ok(server) => server,
        Err(err) => {
            eprintln!(
                "rethinkd: cannot start API on {listen}: {err}. Another process may be using {listen}; stop it or change settings.listen in {}.",
                daemon.cfg.path().display()
            );
            daemon.shutdown();
            std::process::exit(1);
        }
    };
    if let Err(err) = daemon.apply_firewall_after_start() {
        eprintln!(
            "rethinkd: warning: firewall redirects are not active ({err}); DNS/proxy listeners remain available without kernel redirects"
        );
    }
    eprintln!("rethinkd {VERSION} → http://{listen}/");
    // Flush stderr so log-based smoke checks see the banner immediately.
    use std::io::Write;
    let _ = std::io::stderr().flush();

    while !STOP_REQUESTED.load(Ordering::SeqCst) && !daemon_is_stopping(&daemon) {
        std::thread::sleep(Duration::from_millis(1000));
        if STOP_REQUESTED.load(Ordering::SeqCst) || daemon_is_stopping(&daemon) {
            break;
        }
        // Automatic public-IP rotation: evaluates the config schedule once per
        // tick and is a no-op unless enabled with a due next_at.
        let now = now_secs();
        daemon.rotation_tick(now);
        daemon.usage_tick(now);
    }
    daemon.request_stop();
    api.shutdown();
    daemon.shutdown();
}

fn daemon_is_stopping(daemon: &Arc<Daemon>) -> bool {
    daemon.is_stopping()
}
