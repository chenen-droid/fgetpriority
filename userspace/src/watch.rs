// SPDX-License-Identifier: GPL-2.0-only
//! Non-blocking inotify watcher with poll deadlines and path filtering.
#![cfg(any(target_os = "linux", target_os = "android"))]
use std::collections::HashSet;
use std::ffi::CString;
use std::io;
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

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

// Regular files such as /data/system/packages.list are replaced atomically
// (rename over the old inode) by PackageManager or rewritten in place.
// IN_CLOSE_WRITE signals a completed in-place write; link-count changes and
// self-deletion/move signal that the path now refers to a new inode and the
// watcher must be reattached.
const FILE_WATCH_MASK: u32 = (libc::IN_CLOSE_WRITE
    | libc::IN_ATTRIB
    | libc::IN_DELETE_SELF
    | libc::IN_MOVE_SELF) as u32;

const REATTACH_MASK: u32 = (libc::IN_IGNORED
    | libc::IN_Q_OVERFLOW
    | libc::IN_UNMOUNT
    | libc::IN_DELETE_SELF
    | libc::IN_MOVE_SELF) as u32;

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

/// Watches HMA-OSS config directories and a small set of individual files.
/// Root directories such as /data/misc and /data/system see constant unrelated
/// churn, so watching them would wake the daemon on every unrelated file event.
/// New config directories are still picked up by the daemon's periodic stamp
/// check; packages.list is watched directly because installs/uninstalls are
/// rare and hiding must follow them promptly.
pub struct Watcher {
    fd: RawFd,
    watched: HashSet<i32>,
    files: HashSet<i32>,
    errors: Vec<String>,
}

impl Watcher {
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn new(config_dirs: &[PathBuf]) -> io::Result<Self> {
        Self::with_files(config_dirs, &[])
    }

    pub fn with_files(config_dirs: &[PathBuf], files: &[PathBuf]) -> io::Result<Self> {
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut watcher = Self {
            fd,
            watched: HashSet::new(),
            files: HashSet::new(),
            errors: Vec::new(),
        };
        for dir in config_dirs {
            watcher.add_dir(dir);
        }
        for file in files {
            watcher.add_file(file);
        }
        Ok(watcher)
    }

    pub fn errors(&self) -> &[String] {
        &self.errors
    }

    fn add_dir(&mut self, path: &Path) {
        let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
            self.errors
                .push(format!("{}: invalid path", path.display()));
            return;
        };
        let wd = unsafe { libc::inotify_add_watch(self.fd, cpath.as_ptr(), WATCH_MASK) };
        if wd >= 0 {
            self.watched.insert(wd);
        } else {
            let err = io::Error::last_os_error();
            self.errors.push(format!("{}: {err}", path.display()));
        }
    }

    fn add_file(&mut self, path: &Path) {
        let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
            self.errors
                .push(format!("{}: invalid path", path.display()));
            return;
        };
        let wd = unsafe { libc::inotify_add_watch(self.fd, cpath.as_ptr(), FILE_WATCH_MASK) };
        if wd >= 0 {
            self.files.insert(wd);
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
            if self.files.contains(&wd) {
                // A link-count change on a watched file usually means the path
                // was atomically replaced by a new inode; reattach to it.
                if mask & libc::IN_ATTRIB as u32 != 0 {
                    return Scan::Reattach;
                }
                if mask & libc::IN_CLOSE_WRITE as u32 != 0 {
                    return Scan::Activity;
                }
                continue;
            }
            if self.watched.contains(&wd) && CONFIG_NAMES.iter().any(|n| n.as_bytes() == name) {
                return Scan::Activity;
            }
        }
        Scan::None
    }

    #[cfg(test)]
    pub fn wait(&self, timeout: Duration) -> io::Result<Wake> {
        Self::wait_for(Some(self), timeout, None)
    }

    /// A negative fd lets the same atomic signal wait handle pause, debounce
    /// and a missing inotify instance. An interrupted wait returns to the loop.
    pub fn wait_for(
        watcher: Option<&Self>,
        timeout: Duration,
        wait_mask: Option<&libc::sigset_t>,
    ) -> io::Result<Wake> {
        let deadline = Instant::now() + timeout;
        let mut buf = [0u8; 8192];
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(Wake::Timeout);
            }
            let ts = libc::timespec {
                tv_sec: remaining.as_secs() as libc::time_t,
                tv_nsec: remaining.subsec_nanos() as libc::c_long,
            };
            let mut pfd = libc::pollfd {
                fd: watcher.map_or(-1, |w| w.fd),
                events: libc::POLLIN,
                revents: 0,
            };
            // Unblock SIGUSR1 atomically with sleeping, including retries
            // after unrelated inotify traffic.
            let mask = wait_mask.map_or(std::ptr::null(), std::ptr::from_ref);
            let rc = unsafe { libc::ppoll(&mut pfd, 1, &ts, mask) };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            if rc == 0 {
                return Ok(Wake::Timeout);
            }
            let Some(watcher) = watcher else {
                return Ok(Wake::Timeout);
            };
            if pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                return Ok(Wake::Reattach);
            }
            loop {
                let n = unsafe {
                    libc::read(watcher.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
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
                match watcher.scan(&buf[..n as usize]) {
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
