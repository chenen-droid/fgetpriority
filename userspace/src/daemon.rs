// SPDX-License-Identifier: GPL-2.0-only
#![cfg(any(target_os = "linux", target_os = "android"))]
use crate::config;
use crate::guard::{Action, Guard, Observation, CONFIRM};
use crate::netlink;
use crate::sync::{self, ResolveError};
use crate::watch::{Wake, Watcher};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const LOCK_PATH: &str = "/data/adb/modules/fgetpriority/fgp-sync.lock";
const PERIODIC: Duration = Duration::from_secs(30);
const RETRY: Duration = Duration::from_secs(2);
const DEBOUNCE: Duration = Duration::from_millis(150);

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

fn install_signals() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_signal as *const () as usize;
        sa.sa_flags = 0;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }
}

#[cfg(test)]
pub(crate) fn run_loop_for_test(
    roots: &[PathBuf],
    apply: impl Fn(&[crate::policy::Pair]) -> io::Result<()>,
) -> io::Result<()> {
    STOP.store(false, Ordering::SeqCst);
    install_signals();
    run_loop(roots, apply)
}

enum LockState {
    Held(File),
    Busy,
    Unavailable(io::Error),
}

fn acquire_lock(path: &Path) -> LockState {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .custom_flags(libc::O_CLOEXEC)
        .mode(0o600);
    match options.open(path) {
        Ok(file) => {
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                LockState::Held(file)
            } else {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::WouldBlock {
                    LockState::Busy
                } else {
                    LockState::Unavailable(e)
                }
            }
        }
        Err(e) => LockState::Unavailable(e),
    }
}

#[derive(Clone, PartialEq, Eq)]
struct Stamp {
    config_path: Option<PathBuf>,
    config: Option<config::FileStamp>,
    cache_v2: Option<config::FileStamp>,
    cache_old: Option<config::FileStamp>,
    packages: Option<config::FileStamp>,
}

fn current_stamp(roots: &[PathBuf]) -> Stamp {
    let found = config::find_config(roots);
    let (config_path, config, cache_v2, cache_old) = match &found {
        Some(found) => (
            Some(found.path.clone()),
            config::file_stamp(&found.path),
            config::file_stamp(&found.dir.join(config::CACHE_V2)),
            config::file_stamp(&found.dir.join(config::CACHE_OLD)),
        ),
        None => (None, None, None, None),
    };
    Stamp {
        config_path,
        config,
        cache_v2,
        cache_old,
        packages: config::file_stamp(Path::new(config::PACKAGES_LIST)),
    }
}

struct Info {
    apps: usize,
    pairs: usize,
}

fn observe(roots: &[PathBuf], info: &mut Option<Info>, issue: &mut Option<String>) -> Observation {
    match sync::resolve(roots) {
        Ok(resolved) => {
            *info = Some(Info {
                apps: resolved.apps,
                pairs: resolved.pairs.len(),
            });
            *issue = None;
            Observation::Rules(resolved.pairs)
        }
        Err(ResolveError::Config(message)) => {
            *issue = Some(message.clone());
            Observation::Invalid(message)
        }
        Err(ResolveError::Other(message)) => {
            *issue = Some(message.clone());
            Observation::Failure(message)
        }
    }
}

fn make_watcher(roots: &[PathBuf]) -> io::Result<Watcher> {
    let dirs = config::list_app_dirs(roots);
    Watcher::new(roots, &dirs)
}

fn sleep_interruptible(duration: Duration) {
    let deadline = Instant::now() + duration;
    while !STOP.load(Ordering::SeqCst) {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        thread::sleep((deadline - now).min(Duration::from_millis(100)));
    }
}

pub fn run(roots: &[PathBuf]) -> ExitCode {
    match run_inner(roots) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("fgp-sync: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_inner(roots: &[PathBuf]) -> io::Result<()> {
    let _lock = match acquire_lock(Path::new(LOCK_PATH)) {
        LockState::Busy => return Ok(()),
        LockState::Held(file) => Some(file),
        LockState::Unavailable(e) => {
            eprintln!("fgp-sync: lock unavailable: {e}");
            None
        }
    };
    install_signals();
    run_loop(roots, netlink::push_policy)
}

fn run_loop(
    roots: &[PathBuf],
    apply: impl Fn(&[crate::policy::Pair]) -> io::Result<()>,
) -> io::Result<()> {
    let mut guard = Guard::default();
    let mut watcher: Option<Watcher> = None;
    let mut last_stamp: Option<Stamp> = None;
    let mut pending_sync = true;
    let mut failed = false;
    let mut next_check = Instant::now();

    while !STOP.load(Ordering::SeqCst) {
        if pending_sync {
            if watcher.is_none() {
                match make_watcher(roots) {
                    Ok(w) => watcher = Some(w),
                    Err(e) => {
                        eprintln!("fgp-sync: inotify init failed: {e}");
                        sleep_interruptible(RETRY);
                        continue;
                    }
                }
            }
            let stamp = current_stamp(roots);
            let mut info: Option<Info> = None;
            let mut issue: Option<String> = None;
            let result = guard.process(
                || observe(roots, &mut info, &mut issue),
                |pairs| apply(pairs),
                CONFIRM,
            );
            match result {
                Ok(action) => {
                    last_stamp = Some(stamp);
                    failed = false;
                    pending_sync = false;
                    next_check = Instant::now() + PERIODIC;
                    match action {
                        Action::Applied => {
                            if let Some(info) = &info {
                                eprintln!(
                                    "fgp-sync: {} pair(s) from {} app config(s): applied",
                                    info.pairs, info.apps
                                );
                            }
                        }
                        Action::Cleared => {
                            eprintln!(
                                "fgp-sync: policy cleared ({})",
                                issue.as_deref().unwrap_or("configuration invalid")
                            );
                        }
                        Action::Unchanged | Action::Latched => {}
                    }
                }
                Err(e) => {
                    failed = true;
                    pending_sync = false;
                    next_check = Instant::now() + RETRY;
                    eprintln!("fgp-sync: sync failed, retrying: {e}");
                }
            }
        }
        if STOP.load(Ordering::SeqCst) {
            break;
        }
        let Some(w) = watcher.as_ref() else {
            sleep_interruptible(RETRY);
            pending_sync = true;
            continue;
        };
        let timeout = next_check.saturating_duration_since(Instant::now());
        match w.wait(timeout) {
            Ok(Wake::Changed) => {
                thread::sleep(DEBOUNCE);
                watcher = None;
                pending_sync = true;
                failed = false;
            }
            Ok(Wake::Reattach) => {
                watcher = None;
                pending_sync = true;
            }
            Ok(Wake::Timeout) => {
                if Instant::now() >= next_check {
                    if failed || last_stamp.as_ref() != Some(&current_stamp(roots)) {
                        watcher = None;
                        pending_sync = true;
                    } else {
                        next_check = Instant::now() + PERIODIC;
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => {
                eprintln!("fgp-sync: watch error: {e}");
                watcher = None;
                pending_sync = true;
            }
        }
    }
    Ok(())
}
