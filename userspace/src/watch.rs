// SPDX-License-Identifier: GPL-2.0-only
//! Non-blocking inotify watcher with poll deadlines and path filtering.
#![cfg(any(target_os = "linux", target_os = "android"))]
use std::collections::HashMap;
use std::ffi::CString;
use std::io;
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const ROOT_PREFIX: &[u8] = b"hide_my_applist_";
const ROOT_NAMES: &[&str] = &["packages.list"];
const CONFIG_NAMES: &[&str] = &["config.json", "preset_cache_v2.json", "preset_cache.json"];

const WATCH_MASK: u32 = (libc::IN_CLOSE_WRITE
    | libc::IN_CREATE
    | libc::IN_DELETE
    | libc::IN_MOVED_FROM
    | libc::IN_MOVED_TO
    | libc::IN_ATTRIB
    | libc::IN_DELETE_SELF
    | libc::IN_MOVE_SELF
    | libc::IN_ONLYDIR) as u32;

const REATTACH_MASK: u32 = (libc::IN_IGNORED
    | libc::IN_Q_OVERFLOW
    | libc::IN_UNMOUNT
    | libc::IN_DELETE_SELF
    | libc::IN_MOVE_SELF) as u32;

#[derive(Clone, Copy)]
enum Rule {
    Root,
    ConfigDir,
}

impl Rule {
    fn matches(self, name: &[u8]) -> bool {
        match self {
            Rule::Root => {
                name.starts_with(ROOT_PREFIX) || ROOT_NAMES.iter().any(|n| n.as_bytes() == name)
            }
            Rule::ConfigDir => CONFIG_NAMES.iter().any(|n| n.as_bytes() == name),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Wake {
    Changed,
    Reattach,
    Timeout,
}

enum Scan {
    None,
    Activity,
    Reattach,
}

pub struct Watcher {
    fd: RawFd,
    rules: HashMap<i32, Rule>,
    errors: Vec<String>,
}

impl Watcher {
    pub fn new(roots: &[PathBuf], config_dirs: &[PathBuf]) -> io::Result<Self> {
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut watcher = Self {
            fd,
            rules: HashMap::new(),
            errors: Vec::new(),
        };
        for root in roots {
            watcher.add_dir(root, Rule::Root);
        }
        for dir in config_dirs {
            watcher.add_dir(dir, Rule::ConfigDir);
        }
        Ok(watcher)
    }

    pub fn errors(&self) -> &[String] {
        &self.errors
    }

    fn add_dir(&mut self, path: &Path, rule: Rule) {
        let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
            self.errors
                .push(format!("{}: invalid path", path.display()));
            return;
        };
        let wd = unsafe { libc::inotify_add_watch(self.fd, cpath.as_ptr(), WATCH_MASK) };
        if wd >= 0 {
            self.rules.insert(wd, rule);
        } else {
            let err = io::Error::last_os_error();
            self.errors.push(format!("{}: {err}", path.display()));
        }
    }

    fn scan(&self, data: &[u8]) -> Scan {
        let mut off = 0;
        while data.len() - off >= 16 {
            let wd = i32::from_ne_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
            let mask =
                u32::from_ne_bytes([data[off + 4], data[off + 5], data[off + 6], data[off + 7]]);
            let name_len = u32::from_ne_bytes([
                data[off + 12],
                data[off + 13],
                data[off + 14],
                data[off + 15],
            ]) as usize;
            let total = match 16usize.checked_add(name_len) {
                Some(total) if total <= data.len() - off => total,
                _ => break,
            };
            let field = &data[off + 16..off + total];
            let name = match field.iter().position(|&b| b == 0) {
                Some(end) => &field[..end],
                None => field,
            };
            off += (total + 3) & !3;
            if mask & REATTACH_MASK != 0 {
                return Scan::Reattach;
            }
            if let Some(rule) = self.rules.get(&wd) {
                if rule.matches(name) {
                    return Scan::Activity;
                }
            }
        }
        Scan::None
    }

    /// Wait up to `timeout` for a relevant event. Reading is always
    /// non-blocking, so a descriptor never stalls the caller.
    pub fn wait(&self, timeout: Duration) -> io::Result<Wake> {
        let deadline = Instant::now() + timeout;
        let mut buf = [0u8; 8192];
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(Wake::Timeout);
            }
            let ms = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
            let mut pfd = libc::pollfd {
                fd: self.fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: pfd is a single valid pollfd and self.fd lives for the call.
            let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            if rc == 0 {
                return Ok(Wake::Timeout);
            }
            if pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                return Ok(Wake::Reattach);
            }
            loop {
                let n = unsafe {
                    libc::read(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
                };
                if n < 0 {
                    let e = io::Error::last_os_error();
                    if e.kind() == io::ErrorKind::Interrupted {
                        return Err(e);
                    }
                    if e.kind() == io::ErrorKind::WouldBlock {
                        break;
                    }
                    return Err(e);
                }
                if n == 0 {
                    break;
                }
                match self.scan(&buf[..n as usize]) {
                    Scan::Activity => return Ok(Wake::Changed),
                    Scan::Reattach => return Ok(Wake::Reattach),
                    Scan::None => {}
                }
                if Instant::now() >= deadline {
                    return Ok(Wake::Timeout);
                }
            }
        }
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.fd);
        }
    }
}
