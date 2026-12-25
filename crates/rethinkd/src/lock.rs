//! Per-config single-instance lock.
//!
//! The lock is held for the lifetime of a running daemon. Stale firewall rules
//! from a crash/uninstall can therefore only be cleared when no live daemon
//! owns the same config, and duplicate starts exit cleanly without touching
//! iptables.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

pub fn lock_path(config: &Path) -> PathBuf {
    config.with_extension("lock")
}

pub enum LockOutcome {
    Acquired(InstanceLock),
    Busy(String),
}

pub struct InstanceLock {
    _file: std::fs::File,
    _path: PathBuf,
}

#[cfg(unix)]
fn busy_message(path: &Path, config: &Path) -> String {
    let pid = std::fs::read_to_string(path)
        .ok()
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
        .map(|pid| format!(" (pid {pid})"))
        .unwrap_or_default();
    format!(
        "another rethinkd instance is already running{pid} for config {}; refusing to start a duplicate or touch its firewall rules",
        config.display()
    )
}

#[cfg(unix)]
pub fn try_acquire(config: &Path) -> Result<LockOutcome, String> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    let path = lock_path(config);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create lock dir {}: {e}", parent.display()))?;
        }
    }
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o640)
        .open(&path)
        .map_err(|e| format!("open lock {}: {e}", path.display()))?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK)
            || err.raw_os_error() == Some(libc::EAGAIN)
            || err.kind() == std::io::ErrorKind::WouldBlock
        {
            return Ok(LockOutcome::Busy(busy_message(&path, config)));
        }
        return Err(format!("lock {}: {err}", path.display()));
    }
    let _ = file.set_len(0);
    use std::io::{Seek, SeekFrom};
    let _ = file.seek(SeekFrom::Start(0));
    let _ = writeln!(file, "{}", std::process::id());
    let _ = file.flush();
    Ok(LockOutcome::Acquired(InstanceLock {
        _file: file,
        _path: path,
    }))
}

#[cfg(not(unix))]
pub fn try_acquire(config: &Path) -> Result<LockOutcome, String> {
    let path = lock_path(config);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create lock dir {}: {e}", parent.display()))?;
        }
    }
    match OpenOptions::new().write(true).create_new(true).open(&path) {
        Ok(mut file) => {
            let _ = writeln!(file, "{}", std::process::id());
            let _ = file.flush();
            Ok(LockOutcome::Acquired(InstanceLock {
                _file: file,
                _path: path,
            }))
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(LockOutcome::Busy(format!(
            "another rethinkd instance is already running for config {} (lock {})",
            config.display(),
            path.display()
        ))),
        Err(err) => Err(format!("open lock {}: {err}", path.display())),
    }
}

#[cfg(not(unix))]
impl Drop for InstanceLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self._path);
    }
}
