//! Privileged and per-user installation helpers.
//!
//! `rethinkd --install-system --enable` is normally invoked through `pkexec`
//! (polkit) by `rethinkctl setup` or the desktop app. It installs the binaries
//! into `/usr/local/bin` when they are not already in `/usr/bin`, prepares
//! `/etc/rethinkd`, enables the system service at boot, and grants the
//! invoking desktop user read access to the API token. When elevation is
//! declined, `--install-user-autostart` configures a normal-user login
//! autostart so the app still runs in standard (limited) mode.

use rethink_core::config::ConfigStore;
use rethink_core::util::euid;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const UNIT_NAME: &str = "rethinkd.service";

fn print_result(ok: bool, msg: &str) {
    if ok {
        println!("rethinkd: {msg}");
    } else {
        eprintln!("rethinkd: {msg}");
    }
}

fn env_path(name: &str, default: &str) -> PathBuf {
    std::env::var(name)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default))
}

fn home_dir() -> Option<PathBuf> {
    std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
}

fn install_prefix() -> PathBuf {
    env_path("RETHINK_INSTALL_PREFIX", "/usr/local")
}

fn system_config_dir(prefix: &Path) -> PathBuf {
    if prefix == Path::new("/usr/local") || prefix == Path::new("/usr") || prefix == Path::new("/") {
        PathBuf::from("/etc/rethinkd")
    } else {
        prefix.join("etc/rethinkd")
    }
}

fn which(name: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&paths) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Extract uid/gid/home from the env of the requesting user (pkexec/sudo).
fn invoking_user() -> Option<(u32, u32, Option<PathBuf>)> {
    let uid: u32 = std::env::var("PKEXEC_UID")
        .ok()
        .or_else(|| std::env::var("SUDO_UID").ok())
        .and_then(|s| s.trim().parse().ok())?;
    if uid == 0 {
        return None;
    }
    let passwd = fs::read_to_string("/etc/passwd").ok()?;
    for line in passwd.lines() {
        let cols: Vec<&str> = line.split(':').collect();
        if cols.len() >= 6 {
            if let Ok(u) = cols[2].parse::<u32>() {
                if u == uid {
                    let gid = cols[3].parse::<u32>().unwrap_or(uid);
                    let home = if cols[5].trim().is_empty() {
                        None
                    } else {
                        Some(PathBuf::from(cols[5]))
                    };
                    return Some((uid, gid, home));
                }
            }
        }
    }
    None
}

#[cfg(unix)]
fn chown_path(path: &Path, uid: Option<u32>, gid: Option<u32>) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    if let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) {
        unsafe {
            let _ = libc::chown(
                cpath.as_ptr(),
                uid.unwrap_or(u32::MAX),
                gid.unwrap_or(u32::MAX),
            );
        }
    }
}

#[cfg(not(unix))]
fn chown_path(_path: &Path, _uid: Option<u32>, _gid: Option<u32>) {}

#[cfg(unix)]
fn chmod_path(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
fn chmod_path(_path: &Path, _mode: u32) {}

fn copy_binary(source: &Path, target: &Path) -> Result<(), String> {
    if source == target {
        return Ok(());
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let tmp = target.with_extension("new");
    fs::copy(source, &tmp).map_err(|e| format!("copy {} -> {}: {e}", source.display(), tmp.display()))?;
    chmod_path(&tmp, 0o755);
    fs::rename(&tmp, target).map_err(|e| format!("install {}: {e}", target.display()))?;
    Ok(())
}

fn existing_system_unit() -> Option<PathBuf> {
    for candidate in [
        "/lib/systemd/system/rethinkd.service",
        "/usr/lib/systemd/system/rethinkd.service",
        "/etc/systemd/system/rethinkd.service",
    ] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn wait_service_running(timeout: Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if system_service_active() {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

fn service_diagnosis() -> String {
    let mut lines: Vec<String> = Vec::new();
    if let Some(systemctl) = which("systemctl") {
        if let Ok(out) = Command::new(systemctl)
            .args(["status", "--no-pager", "--lines=0", UNIT_NAME])
            .output()
        {
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            for line in text.lines() {
                let line = line.trim();
                if line.starts_with("Active:") || line.starts_with("Main PID:") {
                    lines.push(line.to_string());
                }
            }
        }
    }
    if let Some(journalctl) = which("journalctl") {
        if let Ok(out) = Command::new(journalctl)
            .args(["-u", UNIT_NAME, "-n", "12", "--no-pager", "-o", "cat"])
            .output()
        {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let line = line.trim();
                if !line.is_empty() {
                    lines.push(line.to_string());
                }
            }
        }
    }
    let joined = lines.join("\n");
    if joined.len() > 900 {
        let start = joined.len() - 900;
        format!("…{}", &joined[start..])
    } else {
        joined
    }
}

fn write_system_unit(bin: &Path, config: &Path) -> Result<PathBuf, String> {
    let unit = format!(
        "[Unit]\n\
         Description=Bahurupa system-wide DNS firewall and per-app blocker\n\
         Documentation=https://github.com/kusal630/bahurupa-linux\n\
         Wants=network-online.target\n\
         After=network-online.target\n\n\
         [Service]\n\
         Type=simple\n\
         Environment=RETHINK_CONFIG={config}\n\
         ExecStart={bin} --config {config}\n\
         ExecStopPost={bin} --cleanup --config {config}\n\
         Restart=on-failure\n\
         RestartSec=2\n\
         TimeoutStopSec=15\n\
         CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_SYS_PTRACE CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER CAP_SETUID CAP_SETGID\n\
         NoNewPrivileges=true\n\
         ProtectSystem=strict\n\
         ReadWritePaths=/etc/rethinkd /var/lib/rethinkd /run\n\
         ProtectHome=true\n\
         PrivateTmp=true\n\
         LimitNOFILE=4096\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        config = config.display(),
        bin = bin.display()
    );
    let path = PathBuf::from("/etc/systemd/system").join(UNIT_NAME);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    fs::write(&path, unit).map_err(|e| format!("write {}: {e}", path.display()))?;
    Ok(path)
}

fn write_user_unit(bin: &Path, config: &Path) -> Result<PathBuf, String> {
    let base = std::env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| home_dir().map(|h| h.join(".config")))
        .ok_or_else(|| "cannot determine home directory".to_string())?;
    let dir = base.join("systemd").join("user");
    fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let path = dir.join(UNIT_NAME);
    let unit = format!(
        "[Unit]\n\
         Description=Bahurupa daemon (standard mode)\n\n\
         [Service]\n\
         Type=simple\n\
         Environment=RETHINK_CONFIG={config}\n\
         ExecStart={bin} --config {config}\n\
         Restart=on-failure\n\
         RestartSec=2\n\
         TimeoutStopSec=15\n\n\
         [Install]\n\
         WantedBy=default.target\n",
        config = config.display(),
        bin = bin.display()
    );
    fs::write(&path, unit).map_err(|e| format!("write {}: {e}", path.display()))?;
    Ok(path)
}

fn write_user_autostart_desktop(bin: &Path, config: &Path) -> Result<PathBuf, String> {
    let base = std::env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| home_dir().map(|h| h.join(".config")))
        .ok_or_else(|| "cannot determine home directory".to_string())?;
    let dir = base.join("autostart");
    fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let path = dir.join("rethink-root-daemon.desktop");
    let body = format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=Bahurupa Daemon (standard mode)\n\
         Comment=Start the Bahurupa daemon as your user at login\n\
         Exec={bin} --config {config}\n\
         Terminal=false\n\
         NoDisplay=true\n\
         X-GNOME-Autostart-enabled=true\n",
        config = config.display(),
        bin = bin.display()
    );
    fs::write(&path, body).map_err(|e| format!("write {}: {e}", path.display()))?;
    Ok(path)
}

/// Root-only installer. Copies binaries into the prefix, creates the default
/// config and token, and enables the system service at boot.
pub fn install_system(enable: bool, plan_only: bool) -> i32 {
    // systemd + /etc layout is Linux-only; elsewhere tell the user to run the
    // daemon manually rather than pretending a service was installed.
    if !cfg!(target_os = "linux") {
        let _ = (enable, plan_only);
        print_result(
            false,
            "--install-system is only supported on Linux; start the daemon manually with `rethinkd --config PATH`",
        );
        return 1;
    }
    let source = match std::env::current_exe().and_then(|p| p.canonicalize()) {
        Ok(p) => p,
        Err(e) => {
            print_result(false, &format!("cannot resolve rethinkd path: {e}"));
            return 1;
        }
    };
    let prefix = install_prefix();
    let bin_dir = prefix.join("bin");
    let target_bin = bin_dir.join("rethinkd");
    let etc_dir = system_config_dir(&prefix);
    let config = etc_dir.join("config.json");
    let packaged_bin = PathBuf::from("/usr/bin/rethinkd");
    let is_packaged = existing_system_unit().is_some() && packaged_bin.is_file();
    let installed_bin = if is_packaged { packaged_bin.clone() } else { target_bin.clone() };

    if plan_only {
        println!("rethinkd: install plan (dry-run)");
        println!("  source binary : {}", source.display());
        if is_packaged {
            println!("  existing package service found: {}", existing_system_unit().unwrap().display());
        } else {
            println!("  install binary: {}", target_bin.display());
            for name in ["rethinkctl", "rethink-app"] {
                let sibling = source.parent().map(|p| p.join(name));
                if let Some(sibling) = sibling {
                    if sibling.is_file() {
                        println!("  install binary: {}", bin_dir.join(name).display());
                    }
                }
            }
        }
        println!("  config        : {}", config.display());
        println!("  service       : {}", UNIT_NAME);
        if enable {
            println!("  enable/start  : systemctl enable --now {UNIT_NAME}");
        }
        return 0;
    }

    if euid() != 0 {
        print_result(
            false,
            "--install-system requires administrator permission (run through `rethinkctl setup` or pkexec)",
        );
        return 1;
    }

    if !is_packaged {
        if let Err(err) = copy_binary(&source, &target_bin) {
            print_result(false, &err);
            return 1;
        }
        if let Some(dir) = source.parent() {
            for name in ["rethinkctl", "rethink-app"] {
                let sibling = dir.join(name);
                if sibling.is_file() {
                    let _ = copy_binary(&sibling, &bin_dir.join(name));
                }
            }
        }
    }

    if let Err(err) = fs::create_dir_all(&etc_dir) {
        print_result(false, &format!("create {}: {err}", etc_dir.display()));
        return 1;
    }
    chmod_path(&etc_dir, 0o750);

    let store = ConfigStore::new(config.clone(), None);
    if !config.is_file() {
        if let Err(err) = store.save() {
            print_result(false, &format!("write {}: {err}", config.display()));
            return 1;
        }
    }
    let token = store.token();
    if let Some(parent) = config.parent() {
        chown_path(parent, Some(0), None);
    }
    chmod_path(&config, 0o640);

    // Give the desktop user that approved pkexec access to the token: group
    // read on /etc/rethinkd plus a private copy in the user's config directory
    // (matches what the .deb postinst does).
    if let Some((uid, gid, home)) = invoking_user() {
        chown_path(&etc_dir, Some(0), Some(gid));
        chmod_path(&etc_dir, 0o2750);
        chown_path(&config, Some(0), Some(gid));
        let token_path = etc_dir.join("token");
        chown_path(&token_path, Some(0), Some(gid));
        if let Some(home) = home {
            if home.is_dir() {
                let user_cfg_dir = home.join(".config").join("rethinkd");
                if fs::create_dir_all(&user_cfg_dir).is_ok() {
                    chmod_path(&user_cfg_dir, 0o700);
                    chown_path(&user_cfg_dir, Some(uid), Some(gid));
                    let user_token = user_cfg_dir.join("token");
                    if fs::write(&user_token, format!("{token}\n")).is_ok() {
                        chmod_path(&user_token, 0o600);
                        chown_path(&user_token, Some(uid), Some(gid));
                    }
                }
            }
        }
    }

    // Data directory for caches (root service).
    let _ = fs::create_dir_all("/var/lib/rethinkd/cache");
    // config_dir may be under prefix when RETHINK_INSTALL_PREFIX is used.
    if prefix != Path::new("/usr/local") && prefix != Path::new("/usr") && prefix != Path::new("/") {
        let _ = fs::create_dir_all(prefix.join("var/lib/rethinkd/cache"));
    }

    let service_bin = if is_packaged { packaged_bin } else { installed_bin };
    if !is_packaged {
        if let Err(err) = write_system_unit(&service_bin, &config) {
            print_result(false, &err);
            return 1;
        }
    }

    if let Some(systemctl) = which("systemctl") {
        let _ = Command::new(&systemctl).arg("daemon-reload").output();
        if enable {
            let out = Command::new(&systemctl)
                .args(["enable", UNIT_NAME])
                .output();
            match out {
                Ok(o) if o.status.success() => {
                    // Always restart after installing a new binary so an
                    // already-running service loads the updated executable
                    // (enable --now does not restart an active unit).
                    let restart = Command::new(&systemctl)
                        .args(["restart", UNIT_NAME])
                        .output();
                    match restart {
                        Ok(r) if r.status.success() => {
                            // Type=simple reports "started" before the daemon
                            // finishes binding its ports. Wait briefly and
                            // verify it stayed up so a port conflict is shown
                            // clearly instead of silently looping in systemd.
                            std::thread::sleep(Duration::from_millis(700));
                            if !wait_service_running(Duration::from_secs(4)) {
                                let diag = service_diagnosis();
                                eprintln!(
                                    "rethinkd: root service {UNIT_NAME} did not stay running after restart."
                                );
                                if !diag.is_empty() {
                                    eprintln!("{diag}");
                                }
                                eprintln!(
                                    "rethinkd: fix the reported endpoint/port issue, then run Start / repair root service (or `sudo systemctl restart {UNIT_NAME}`)."
                                );
                                return 1;
                            }
                            if let Some((_, _, Some(home))) = invoking_user() {
                                let _ = Command::new(&systemctl)
                                    .args(["--user", "disable", "--now", UNIT_NAME])
                                    .output();
                                remove_user_autostart_files(&home);
                            }
                            println!("rethinkd: installed {} and enabled {UNIT_NAME} for boot", service_bin.display());
                        }
                        Ok(r) => {
                            let stderr = String::from_utf8_lossy(&r.stderr);
                            eprintln!("rethinkd: systemctl restart failed: {}", stderr.trim());
                            return 1;
                        }
                        Err(e) => {
                            print_result(false, &format!("systemctl restart: {e}"));
                            return 1;
                        }
                    }
                }
                Ok(o) => {
                    let stderr = String::from_utf8_lossy(&o.stderr);
                    eprintln!("rethinkd: systemctl enable failed: {}", stderr.trim());
                    return 1;
                }
                Err(e) => {
                    print_result(false, &format!("systemctl enable: {e}"));
                    return 1;
                }
            }
        } else {
            println!("rethinkd: installed {} (service not enabled)", service_bin.display());
        }
    } else {
        println!("rethinkd: installed {} — systemd not found", service_bin.display());
    }
    0
}

pub fn system_service_installed() -> bool {
    existing_system_unit().is_some()
}

pub fn system_service_active() -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }
    Command::new("systemctl")
        .args(["is-active", "--quiet", UNIT_NAME])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn system_service_enabled() -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }
    for candidate in [
        "/etc/systemd/system/multi-user.target.wants/rethinkd.service",
        "/etc/systemd/system/default.target.wants/rethinkd.service",
        "/etc/systemd/system/graphical.target.wants/rethinkd.service",
        "/lib/systemd/system/multi-user.target.wants/rethinkd.service",
        "/usr/lib/systemd/system/multi-user.target.wants/rethinkd.service",
    ] {
        if Path::new(candidate).exists() {
            return true;
        }
    }
    which("systemctl")
        .map(|systemctl| {
            Command::new(systemctl)
                .args(["is-enabled", "--quiet", UNIT_NAME])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        })
        .unwrap_or(false)
}

fn remove_user_autostart_files(home: &Path) {
    let _ = fs::remove_file(home.join(".config/systemd/user").join(UNIT_NAME));
    let _ = fs::remove_file(home.join(".config/autostart/rethink-root-daemon.desktop"));
}

fn user_config_base() -> Option<PathBuf> {
    std::env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| home_dir().map(|h| h.join(".config")))
}

/// True when a per-user login autostart (systemd user unit or XDG desktop
/// entry) is present for the desktop user.
pub fn user_autostart_installed() -> bool {
    let Some(base) = user_config_base() else { return false };
    base.join("systemd/user").join(UNIT_NAME).is_file()
        || base.join("autostart/rethink-root-daemon.desktop").is_file()
}

/// Remove/disable per-user login autostart without killing the currently
/// running daemon (so this session keeps working until logout/reboot).
pub fn disable_user_autostart(plan_only: bool) -> Result<String, String> {
    if !cfg!(target_os = "linux") {
        return Err("login autostart is only supported on Linux".into());
    }
    if plan_only {
        return Ok("disable per-user login autostart (systemd --user + XDG autostart files)".into());
    }
    if let Some(systemctl) = which("systemctl") {
        let _ = Command::new(systemctl)
            .args(["--user", "disable", UNIT_NAME])
            .output();
    }
    if let Some(home) = home_dir() {
        // Respect a custom XDG_CONFIG_HOME for the XDG desktop entry.
        if let Some(base) = user_config_base() {
            let _ = fs::remove_file(base.join("systemd/user").join(UNIT_NAME));
            let _ = fs::remove_file(base.join("autostart/rethink-root-daemon.desktop"));
        }
        remove_user_autostart_files(&home);
    }
    Ok("disabled per-user login autostart (current session keeps running)".into())
}

/// Toggle boot autostart of the root system service. Must run as root (invoked
/// directly by the root daemon or through pkexec from the app/CLI).
pub fn set_system_service_autostart(enable: bool, plan_only: bool) -> Result<String, String> {
    if !cfg!(target_os = "linux") {
        return Err("system service autostart is only supported on Linux".into());
    }
    if plan_only {
        return Ok(format!(
            "would {} root service rethinkd.service for future boots",
            if enable { "enable and start" } else { "disable" }
        ));
    }
    if euid() != 0 {
        return Err("administrator permission required".into());
    }
    let Some(systemctl) = which("systemctl") else {
        return Err("systemctl not found".into());
    };
    if enable && !system_service_installed() {
        return Err("system service unit is not installed; run `rethinkctl setup` first".into());
    }
    let _ = Command::new(&systemctl).args(["daemon-reload"]).output();
    if enable {
        let out = Command::new(&systemctl).args(["enable", UNIT_NAME]).output()
            .map_err(|e| format!("systemctl enable: {e}"))?;
        if !out.status.success() {
            return Err(format!("systemctl enable failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
        if !system_service_active() {
            let start = Command::new(&systemctl).args(["start", UNIT_NAME]).output()
                .map_err(|e| format!("systemctl start: {e}"))?;
            if !start.status.success() {
                return Err(format!("systemctl start failed: {}", String::from_utf8_lossy(&start.stderr).trim()));
            }
            std::thread::sleep(Duration::from_millis(700));
            if !wait_service_running(Duration::from_secs(4)) {
                let diag = service_diagnosis();
                return Err(format!(
                    "root service started but is not running{}",
                    if diag.is_empty() { String::new() } else { format!(":\n{diag}") }
                ));
            }
        }
        Ok("root service rethinkd.service enabled and running (starts at every boot)".into())
    } else {
        let out = Command::new(&systemctl).args(["disable", UNIT_NAME]).output()
            .map_err(|e| format!("systemctl disable: {e}"))?;
        if !out.status.success() {
            // Already disabled is fine.
            let stderr = String::from_utf8_lossy(&out.stderr).to_lowercase();
            if !stderr.contains("not loaded") && !stderr.contains("no such file") {
                return Err(format!("systemctl disable failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
            }
        }
        Ok("root service boot autostart disabled (current daemon keeps running until stopped/rebooted)".into())
    }
}

/// Status of root *and* per-user login autostart, exposed through the API and
/// CLI. Purely read-only.
pub fn service_status_value() -> serde_json::Value {
    let installed = system_service_installed();
    let enabled = if installed { system_service_enabled() } else { false };
    let active = if installed { system_service_active() } else { false };
    let user_auto = user_autostart_installed();
    let base = user_config_base().unwrap_or_else(|| PathBuf::from("~/.config"));
    serde_json::json!({
        "root": {
            "installed": installed,
            "enabled": enabled,
            "active": active,
            "unit": UNIT_NAME,
        },
        "user": {
            "autostart": user_auto,
            "unit_path": base.join("systemd/user").join(UNIT_NAME).display().to_string(),
            "desktop_path": base.join("autostart/rethink-root-daemon.desktop").display().to_string(),
        },
        "platform": if cfg!(target_os = "linux") { "linux" } else { std::env::consts::OS },
    })
}

/// Enable a per-user login autostart (standard/unprivileged mode). Uses a
/// systemd user unit when available, with an XDG autostart fallback.
pub fn install_user_autostart(bin: &Path, config: &Path, enable: bool, plan_only: bool) -> Result<String, String> {
    if !cfg!(target_os = "linux") {
        let _ = (bin, config, enable, plan_only);
        return Err(format!(
            "login autostart is only supported on Linux (systemd/XDG); start the daemon manually with `rethinkd --config {}`",
            config.display()
        ));
    }
    if enable && (system_service_active() || system_service_enabled()) {
        // Never run a second per-user daemon alongside an active/enabled root
        // system service: it would race for the API port and double firewall
        // work. An explicitly disabled/stopped system unit does not block the
        // standard-mode fallback.
        let active = system_service_active();
        let user_unit = home_dir().map(|h| h.join(".config/systemd/user").join(UNIT_NAME));
        if let Some(user_unit) = &user_unit {
            if user_unit.is_file() || home_dir().map(|h| h.join(".config/autostart/rethink-root-daemon.desktop").is_file()).unwrap_or(false) {
                if let Some(systemctl) = which("systemctl") {
                    let _ = Command::new(&systemctl)
                        .args(["--user", "disable", "--now", UNIT_NAME])
                        .output();
                }
                if let Some(home) = home_dir() {
                    remove_user_autostart_files(&home);
                }
            }
        }
        return Ok(if active {
            "root system service rethinkd.service is active; per-user autostart is not needed".to_string()
        } else {
            "root system service rethinkd.service is already installed; per-user autostart skipped (start the root service instead)".to_string()
        });
    }
    if plan_only {
        let base = home_dir()
            .map(|h| h.join(".config"))
            .unwrap_or_else(|| PathBuf::from("~/.config"));
        return Ok(format!(
            "{} user autostart plan (standard mode): {} + {} (config {})",
            if enable { "enable" } else { "disable" },
            base.join("systemd/user/rethinkd.service").display(),
            base.join("autostart/rethink-root-daemon.desktop").display(),
            config.display()
        ));
    }
    if !enable {
        return disable_user_autostart(false);
    }
    if let Some(parent) = config.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let unit = write_user_unit(bin, config)?;
    let mut systemd_started = false;
    if let Some(systemctl) = which("systemctl") {
        let reload = Command::new(&systemctl)
            .args(["--user", "daemon-reload"])
            .output();
        if matches!(&reload, Ok(o) if o.status.success()) {
            let action = if enable { "enable" } else { "disable" };
            let mut args = vec!["--user", action];
            if enable {
                args.push("--now");
            }
            args.push(UNIT_NAME);
            if let Ok(o) = Command::new(&systemctl).args(&args).output() {
                if o.status.success() {
                    systemd_started = enable;
                }
            }
        }
    }
    if enable && !systemd_started {
        // Fallback for sessions without a user systemd manager.
        let desktop = write_user_autostart_desktop(bin, config)?;
        let _ = Command::new(bin)
            .arg("--config")
            .arg(config)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
        return Ok(format!(
            "standard mode: wrote {} (user systemd unavailable; XDG autostart {}) — firewall and port 53 need admin rights",
            unit.display(),
            desktop.display()
        ));
    }
    if enable {
        Ok(format!(
            "standard mode (limited): enabled user service {} at login — firewall and port 53 need admin rights",
            unit.display()
        ))
    } else {
        Ok(format!("disabled user autostart ({})", unit.display()))
    }
}
