use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Resolve the daemon config path using the same rules as the original app:
/// `$RETHINK_CONFIG`, then `/etc/rethinkd/config.json` for root, otherwise
/// `~/.config/rethinkd/config.json`. On Windows the per-user directory is
/// `%APPDATA%\rethinkd\config.json` because `/etc` does not exist there.
pub fn default_config_path() -> std::path::PathBuf {
    if let Ok(path) = std::env::var("RETHINK_CONFIG") {
        if !path.trim().is_empty() {
            return std::path::PathBuf::from(path);
        }
    }
    #[cfg(windows)]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            if !appdata.trim().is_empty() {
                return std::path::PathBuf::from(appdata).join("rethinkd").join("config.json");
            }
        }
        if let Some(home) = home_dir() {
            return home.join("AppData").join("Roaming").join("rethinkd").join("config.json");
        }
        return std::path::PathBuf::from("rethinkd").join("config.json");
    }
    #[cfg(not(windows))]
    {
        if euid() == 0 {
            return std::path::PathBuf::from("/etc/rethinkd/config.json");
        }
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .unwrap_or_else(|_| "/tmp".into());
        std::path::PathBuf::from(home).join(".config/rethinkd/config.json")
    }
}

/// Per-user home directory: `$HOME` on Unix, `%USERPROFILE%` on Windows.
pub fn home_dir() -> Option<std::path::PathBuf> {
    for key in ["HOME", "USERPROFILE"] {
        if let Ok(value) = std::env::var(key) {
            if !value.trim().is_empty() {
                return Some(std::path::PathBuf::from(value));
            }
        }
    }
    None
}

/// Per-user cache directory (`$XDG_CACHE_HOME`, else `~/.cache`, else the
/// platform temp dir) with `app` appended.
pub fn cache_dir(app: &str) -> std::path::PathBuf {
    if let Ok(base) = std::env::var("XDG_CACHE_HOME") {
        if !base.trim().is_empty() {
            return std::path::PathBuf::from(base).join(app);
        }
    }
    if let Some(home) = home_dir() {
        return home.join(".cache").join(app);
    }
    std::env::temp_dir().join(app)
}

/// Whether this platform has the Linux kernel hooks the daemon relies on for
/// real firewalling, port-53 hijacking and transparent proxying. Other
/// platforms still run DNS filtering and a local (non-transparent) proxy.
pub fn has_kernel_firewall() -> bool {
    cfg!(target_os = "linux")
}

pub fn euid() -> u32 {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() as u32 }
    }
    #[cfg(not(unix))]
    {
        // No POSIX uid on this platform; report a non-root sentinel.
        1000
    }
}

/// Capability bit numbers from linux/capability.h.
pub const CAP_NET_BIND_SERVICE: u32 = 10;
pub const CAP_NET_ADMIN: u32 = 12;
pub const CAP_NET_RAW: u32 = 13;

pub fn has_capability(bit: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = std::fs::read_to_string("/proc/self/status") {
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("CapEff:") {
                    if let Ok(value) = u64::from_str_radix(rest.trim(), 16) {
                        return value & (1u64 << bit) != 0;
                    }
                }
            }
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = bit;
        false
    }
}

/// Whether this process can apply the real firewall, bind privileged DNS ports
/// and use transparent proxy redirection. Only Linux has those kernel hooks;
/// every other platform reports limited/standard mode honestly.
pub fn has_admin_privileges() -> bool {
    #[cfg(target_os = "linux")]
    {
        if euid() == 0 {
            return true;
        }
        return has_capability(CAP_NET_ADMIN)
            && has_capability(CAP_NET_BIND_SERVICE)
            && has_capability(CAP_NET_RAW);
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

pub fn os_name() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = std::fs::read_to_string("/etc/os-release") {
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("PRETTY_NAME=") {
                    return rest.trim().trim_matches('"').to_string();
                }
            }
        }
    }
    std::env::consts::OS.to_string()
}

pub fn kernel_release() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = std::fs::read_to_string("/proc/sys/kernel/osrelease") {
            return text.trim().to_string();
        }
    }
    "unknown".into()
}

pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .unwrap_or(18777)
}

/// Constant-time-ish string comparison for API tokens.
pub fn secure_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Atomically replace a private daemon state file (mode 0600 on Unix).
/// Writes a sibling temp file, fsyncs it, then renames so a crash mid-write can
/// never leave a truncated state file. Parent directories are created.
pub fn write_private_file(path: &std::path::Path, data: &[u8]) -> Result<(), String> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create state dir: {e}"))?;
        }
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let result = (|| -> Result<(), String> {
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp).map_err(|e| format!("open state temp: {e}"))?;
        file.write_all(data).map_err(|e| format!("write state: {e}"))?;
        file.sync_all().map_err(|e| format!("sync state: {e}"))?;
        drop(file);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        if std::fs::rename(&tmp, path).is_err() {
            // Windows cannot rename over an existing file.
            let _ = std::fs::remove_file(path);
            std::fs::rename(&tmp, path).map_err(|e| format!("replace state: {e}"))?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}
