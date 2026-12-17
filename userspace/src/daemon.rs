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
const WAIT_SLICE: Duration = Duration::from_millis(500);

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
    stop: &AtomicBool,
    apply: impl Fn(&[crate::policy::Pair]) -> io::Result<()>,
) -> io::Result<()> {
    run_loop(roots, apply, stop)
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
            if resolved.is_empty_scope() {
                *info = None;
                let message = format!(
                    "configuration has no scoped apps ({})",
                    resolved.config_path.display()
                );
                *issue = Some(message.clone());
                Observation::Empty(message)
            } else {
                *info = Some(Info {
                    apps: resolved.apps,
                    pairs: resolved.pairs.len(),
                });
                *issue = None;
                Observation::Rules(resolved.pairs)
            }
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

fn sleep_interruptible(stop: &AtomicBool, duration: Duration) {
    let deadline = Instant::now() + duration;
    while !stop.load(Ordering::SeqCst) {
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
        LockState::Held(file) => file,
        LockState::Unavailable(e) => {
            return Err(io::Error::new(
                e.kind(),
                format!("cannot acquire lock {LOCK_PATH}: {e}"),
            ));
        }
    };
    install_signals();
    run_loop(roots, netlink::push_policy, &STOP)
}

fn run_loop(
    roots: &[PathBuf],
    apply: impl Fn(&[crate::policy::Pair]) -> io::Result<()>,
    stop: &AtomicBool,
) -> io::Result<()> {
    let mut guard = Guard::default();
    let mut watcher: Option<Watcher> = None;
    let mut watch_init_logged = false;
    let mut last_stamp: Option<Stamp> = None;
    let mut pending_sync = true;
    let mut failed = false;
    let mut next_check = Instant::now();

    while !stop.load(Ordering::SeqCst) {
        if pending_sync {
            if watcher.is_none() {
                match make_watcher(roots) {
                    Ok(w) => {
                        for message in w.errors() {
                            eprintln!("fgp-sync: watch unavailable: {message}");
                        }
                        watcher = Some(w);
                        watch_init_logged = false;
                    }
                    Err(e) => {
                        if !watch_init_logged {
                            eprintln!(
                                "fgp-sync: inotify init failed, continuing without events: {e}"
                            );
                            watch_init_logged = true;
                        }
                    }
                }
            }
            // Even without an inotify fd, run the configuration check so stale
            // policies can still be cleared and periodic stamp checks work.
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
        if stop.load(Ordering::SeqCst) {
            break;
        }

        if Instant::now() >= next_check {
            if failed || last_stamp.as_ref() != Some(&current_stamp(roots)) {
                watcher = None;
                pending_sync = true;
                continue;
            }
            // Local inputs are unchanged; reconcile the kernel table in case an
            // external process (--clear / --once) modified it.
            match guard.reconcile(|pairs| apply(pairs)) {
                Ok(_) => {
                    failed = false;
                    next_check = Instant::now() + PERIODIC;
                }
                Err(e) => {
                    eprintln!("fgp-sync: periodic reconcile failed, retrying: {e}");
                    failed = true;
                    next_check = Instant::now() + RETRY;
                }
            }
        }

        if let Some(w) = watcher.as_ref() {
            let remaining = next_check.saturating_duration_since(Instant::now());
            let timeout = remaining.min(WAIT_SLICE);
            match w.wait(timeout) {
                Ok(Wake::Changed) => {
                    sleep_interruptible(stop, DEBOUNCE);
                    watcher = None;
                    pending_sync = true;
                    failed = false;
                }
                Ok(Wake::Reattach) => {
                    watcher = None;
                    pending_sync = true;
                }
                Ok(Wake::Timeout) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    eprintln!("fgp-sync: watch error: {e}");
                    watcher = None;
                    pending_sync = true;
                }
            }
        } else {
            let remaining = next_check.saturating_duration_since(Instant::now());
            sleep_interruptible(stop, remaining.min(WAIT_SLICE));
        }
    }
    Ok(())
}
