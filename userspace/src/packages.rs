// SPDX-License-Identifier: GPL-2.0-only
use crate::config::PACKAGES_LIST;
use std::collections::HashMap;
use std::path::Path;
use std::process::{Command, Stdio};

const MAX_CMD_OUTPUT: usize = 16 * 1024 * 1024;
#[cfg(any(target_os = "linux", target_os = "android"))]
const CMD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
#[cfg(any(target_os = "linux", target_os = "android"))]
const CMD_POLL: std::time::Duration = std::time::Duration::from_millis(50);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Package {
    pub name: String,
    pub appid: u32,
    pub system: bool,
    /// Some(true) when codePath lives under /data/app/, from `cmd package list -f`.
    pub app_dir: Option<bool>,
    /// Some(true) when packages.list dataDir lives under /data/user/0 or /data/data.
    pub data_dir: Option<bool>,
}

impl Package {
    pub fn has_app_dir(&self) -> bool {
        // Unknown app_dir stays false: under-counting only pushes the
        // detector's gap positive, while over-counting causes a negative gap.
        self.app_dir.unwrap_or(false)
    }

    pub fn has_data_dir(&self) -> bool {
        self.data_dir.unwrap_or(true)
    }
}

#[derive(Clone, Default)]
pub struct PackageDb {
    entries: Vec<Package>,
    index: HashMap<String, usize>,
    system_flags_loaded: bool,
    app_dirs_loaded: bool,
}

impl PackageDb {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> &[Package] {
        &self.entries
    }

    pub fn find(&self, name: &str) -> Option<&Package> {
        self.index.get(name).map(|&i| &self.entries[i])
    }

    pub fn add(&mut self, name: &str, appid: u32) {
        if let Some(&i) = self.index.get(name) {
            if self.entries[i].appid == 0 {
                self.entries[i].appid = appid;
            }
            return;
        }
        let i = self.entries.len();
        self.entries.push(Package {
            name: name.to_string(),
            appid,
            system: false,
            app_dir: None,
            data_dir: None,
        });
        self.index.insert(name.to_string(), i);
    }

    pub fn parse_packages_list(&mut self, bytes: &[u8]) -> bool {
        for line in bytes.split(|&b| b == b'\n') {
            let line = String::from_utf8_lossy(line);
            let mut fields = line.split_whitespace();
            let (Some(name), Some(uid)) = (fields.next(), fields.next()) else {
                continue;
            };
            let Ok(uid) = uid.parse::<i64>() else {
                continue;
            };
            if uid < 0 || name.starts_with('#') || name == "shared_user" {
                continue;
            }
            self.add(name, (uid % 100000) as u32);
            let _debuggable = fields.next();
            let data_dir = fields.next();
            if let (Some(dir), Some(&i)) = (data_dir, self.index.get(name)) {
                self.entries[i].data_dir = Some(
                    dir.starts_with("/data/user/0/") || dir.starts_with("/data/data/"),
                );
            }
        }
        !self.entries.is_empty()
    }

    /// Parse `cmd package list packages -f` output:
    /// `package:<codePath>=<package>`. Marks /data/app code paths.
    pub fn parse_cmd_paths(&mut self, bytes: &[u8]) -> bool {
        let mut parsed = Vec::new();
        for raw in bytes.split(|&b| b == b'\n') {
            let line = String::from_utf8_lossy(raw);
            let line = line.trim_end_matches('\r').trim();
            if line.is_empty() {
                continue;
            }
            let Some(rest) = line.strip_prefix("package:") else {
                return false;
            };
            let Some((path, name)) = rest.rsplit_once('=') else {
                return false;
            };
            if path.is_empty() || name.is_empty() {
                return false;
            }
            parsed.push((name.to_string(), path.starts_with("/data/app/")));
        }
        if parsed.is_empty() {
            return false;
        }
        for (name, app_dir) in parsed {
            if let Some(&i) = self.index.get(&name) {
                self.entries[i].app_dir = Some(app_dir);
            }
        }
        self.app_dirs_loaded = true;
        true
    }

    /// Parse `cmd package list packages -U` output. Returns false without
    /// modifying the database when any non-empty line is unrecognized.
    pub fn parse_cmd_uids(&mut self, bytes: &[u8]) -> bool {
        let mut parsed = Vec::new();
        for raw in bytes.split(|&b| b == b'\n') {
            let line = String::from_utf8_lossy(raw);
            let line = line.trim_end_matches('\r').trim();
            if line.is_empty() {
                continue;
            }
            let Some(rest) = line.strip_prefix("package:") else {
                return false;
            };
            let Some((name, uid_part)) = rest.split_once(" uid:") else {
                return false;
            };
            let Some(uid_text) = uid_part.split_whitespace().next() else {
                return false;
            };
            let Ok(uid) = uid_text.parse::<u64>() else {
                return false;
            };
            if name.is_empty() {
                return false;
            }
            parsed.push((name.to_string(), (uid % 100000) as u32));
        }
        if parsed.is_empty() {
            return false;
        }
        for (name, appid) in parsed {
            self.add(&name, appid);
        }
        true
    }

    /// Parse `cmd package list packages -s` output. Returns false without
    /// modifying the database when any non-empty line is unrecognized.
    pub fn parse_system_flags(&mut self, bytes: &[u8]) -> bool {
        let mut names = Vec::new();
        for raw in bytes.split(|&b| b == b'\n') {
            let line = String::from_utf8_lossy(raw);
            let line = line.trim_end_matches('\r').trim();
            if line.is_empty() {
                continue;
            }
            let Some(name) = line.strip_prefix("package:") else {
                return false;
            };
            if name.is_empty() {
                return false;
            }
            names.push(name.to_string());
        }
        if names.is_empty() {
            return false;
        }
        for name in names {
            if let Some(&i) = self.index.get(&name) {
                self.entries[i].system = true;
            }
        }
        self.system_flags_loaded = true;
        true
    }

    pub fn has_system_flags(&self) -> bool {
        self.system_flags_loaded
    }

    /// Drop cached system-package flags after a failed reload without
    /// discarding the base package database or app_dir results.
    pub fn invalidate_system_flags(&mut self) {
        for entry in &mut self.entries {
            entry.system = false;
        }
        self.system_flags_loaded = false;
    }

    pub fn has_app_dirs(&self) -> bool {
        self.app_dirs_loaded
    }

    pub fn load_packages_file(&mut self, path: &Path) -> bool {
        let Ok(bytes) = std::fs::read(path) else {
            return false;
        };
        self.parse_packages_list(&bytes)
    }

    pub fn load_packages_cmd(&mut self) -> bool {
        match run_capture(&["package", "list", "packages", "-U"]) {
            Some(out) => self.parse_cmd_uids(&out),
            None => false,
        }
    }

    pub fn load_system_flags(&mut self) -> bool {
        match run_capture(&["package", "list", "packages", "-s"]) {
            Some(out) => self.parse_system_flags(&out),
            None => false,
        }
    }

    pub fn load_app_dirs_with(&mut self, load: impl FnOnce() -> Option<Vec<u8>>) -> bool {
        match load() {
            Some(out) => self.parse_cmd_paths(&out),
            None => false,
        }
    }

    pub fn load_app_dirs(&mut self) -> bool {
        self.load_app_dirs_with(|| run_capture(&["package", "list", "packages", "-f"]))
    }
}

/// Run a system command with a hard timeout, without spawning helper threads.
/// Output is drained non-blockingly; once the child exits, whatever has been
/// buffered is accepted even if a descendant still holds the pipe open.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn run_capture(args: &[&str]) -> Option<Vec<u8>> {
    capture(Command::new("/system/bin/cmd").args(args), CMD_TIMEOUT)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn capture(command: &mut Command, timeout: std::time::Duration) -> Option<Vec<u8>> {
    use std::io;
    use std::os::fd::AsRawFd;
    use std::thread;
    use std::time::{Duration, Instant};

    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let fd = stdout.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }

    let deadline = Instant::now() + timeout;
    let mut exit_delay = Duration::from_millis(2);
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let mut status = match child.try_wait() {
            Ok(status) => status,
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        };
        let mut eof = false;
        loop {
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n > 0 {
                if out.len() + (n as usize) > MAX_CMD_OUTPUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                out.extend_from_slice(&buf[..n as usize]);
                continue;
            }
            if n == 0 {
                eof = true;
                break;
            }
            let e = io::Error::last_os_error();
            match e.kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => break,
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            }
        }
        if status.is_none() {
            status = match child.try_wait() {
                Ok(status) => status,
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            };
            if status.is_some() && !eof {
                // The final write may have raced our non-blocking read.
                continue;
            }
        }
        if let Some(status) = status {
            if !status.success() {
                return None;
            }
            return Some(out);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        if eof {
            // EOF often precedes process exit by a fraction of a millisecond.
            // Back off if the child stays alive after closing its output.
            thread::sleep(remaining.min(exit_delay));
            exit_delay = (exit_delay * 2).min(CMD_POLL);
        } else {
            let ms = remaining
                .min(CMD_POLL)
                .as_millis()
                .clamp(1, i32::MAX as u128) as i32;
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
            if rc < 0 {
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            }
        }
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn shell(script: &str, timeout: Duration) -> Option<Vec<u8>> {
        capture(Command::new("sh").args(["-c", script]), timeout)
    }

    #[test]
    fn closed_stdout_still_requires_successful_exit() {
        let prefix = "printf ok; exec 1>&-; sleep 0.04";
        assert_eq!(shell(prefix, CMD_TIMEOUT).as_deref(), Some(&b"ok"[..]));
        assert!(shell(&format!("{prefix}; exit 7"), CMD_TIMEOUT).is_none());
    }

    #[test]
    fn closed_stdout_does_not_extend_child_deadline() {
        let start = Instant::now();
        assert!(shell("exec 1>&-; exec sleep 3", Duration::from_millis(120)).is_none());
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn run_capture(args: &[&str]) -> Option<Vec<u8>> {
    let output = Command::new("/system/bin/cmd")
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() || output.stdout.len() > MAX_CMD_OUTPUT {
        return None;
    }
    Some(output.stdout)
}

/// Load the installed package list (UIDs only) without the system-package
/// query.  Callers decide whether system flags are needed from the parsed
/// rules and this database.
pub fn load_base() -> Result<PackageDb, String> {
    let mut db = PackageDb::new();
    if !db.load_packages_file(Path::new(PACKAGES_LIST)) {
        let _ = db.load_packages_cmd();
    }
    if db.is_empty() {
        return Err("cannot load package list".to_string());
    }
    Ok(db)
}

/// Load packages from packages.list, falling back to `cmd package list -U`,
/// then optionally mark system packages. Any failed query needed for the
/// policy is an error so callers do not apply incomplete metadata.
pub fn load_for(need_system_flags: bool) -> Result<PackageDb, String> {
    let mut db = load_base()?;
    if need_system_flags && !db.load_system_flags() {
        return Err("cannot load system package flags".to_string());
    }
    Ok(db)
}

pub fn load() -> Result<PackageDb, String> {
    load_for(true)
}
