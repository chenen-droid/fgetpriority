// SPDX-License-Identifier: GPL-2.0-only
#![cfg(any(target_os = "linux", target_os = "android"))]
use crate::config;
use crate::guard::{Action, Guard, Observation, CONFIRM};
use crate::netlink;
use crate::state::{self, Paths, RequestCommand, Status};
use crate::sync::{self, ResolveError};
use crate::watch::{Wake, Watcher};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const PERIODIC: Duration = Duration::from_secs(30);
const RETRY: Duration = Duration::from_secs(2);
const DEBOUNCE: Duration = Duration::from_millis(150);
const WAIT_SLICE: Duration = Duration::from_millis(500);

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

extern "C" fn on_wake(_: libc::c_int) {}

fn install_signals() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_signal as *const () as usize;
        sa.sa_flags = 0;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        sa.sa_sigaction = on_wake as *const () as usize;
        libc::sigaction(libc::SIGUSR1, &sa, std::ptr::null_mut());
    }
}

#[cfg(test)]
pub(crate) fn run_loop_for_test(
    roots: &[PathBuf],
    paths: &Paths,
    stop: &AtomicBool,
    apply: impl Fn(&[crate::policy::Pair]) -> io::Result<()>,
) -> io::Result<()> {
    run_loop(roots, paths, apply, stop)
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

struct PidGuard {
    path: PathBuf,
}

impl PidGuard {
    fn create(path: &Path) -> io::Result<Self> {
        state::write_atomic(path, &format!("{}\n", std::process::id()))?;
        Ok(Self {
            path: path.to_path_buf(),
        })
    }
}

impl Drop for PidGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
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
    config_path: String,
}

fn observe(roots: &[PathBuf], info: &mut Option<Info>, issue: &mut Option<String>) -> Observation {
    match sync::resolve(roots) {
        Ok(resolved) => {
            let path = resolved.config_path.display().to_string();
            if resolved.is_empty_scope() {
                *info = Some(Info {
                    apps: 0,
                    pairs: 0,
                    config_path: path.clone(),
                });
                let message = format!("configuration has no scoped apps ({path})");
                *issue = Some(message.clone());
                Observation::Empty(message)
            } else {
                *info = Some(Info {
                    apps: resolved.apps,
                    pairs: resolved.pairs.len(),
                    config_path: path,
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

fn take_request(paths: &Paths) -> Option<state::Request> {
    let text = fs::read_to_string(paths.request()).ok()?;
    let _ = fs::remove_file(paths.request());
    match state::parse_request(&text) {
        Some(request) => Some(request),
        None => {
            eprintln!("fgp-sync: ignoring malformed control request");
            None
        }
    }
}

fn save_status(paths: &Paths, status: &mut Status) {
    status.stamp_now();
    if let Err(e) = status.write(paths) {
        eprintln!("fgp-sync: cannot write status file: {e}");
    }
}

fn set_status(paths: &Paths, status: &mut Status, action: &str, message: &str, paused: bool) {
    status.action = action.to_string();
    status.message = message.to_string();
    status.paused = paused;
    save_status(paths, status);
}

fn write_reply(paths: &Paths, id: &str, ok: bool, message: &str) {
    if let Err(e) = state::write_result(paths, id, ok, message) {
        eprintln!("fgp-sync: cannot write control reply: {e}");
    }
}

pub fn run(roots: &[PathBuf], paths: &Paths) -> ExitCode {
    match run_inner(roots, paths) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("fgp-sync: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_inner(roots: &[PathBuf], paths: &Paths) -> io::Result<()> {
    let lock_path = paths.lock();
    let _lock = match acquire_lock(&lock_path) {
        LockState::Busy => return Ok(()),
        LockState::Held(file) => file,
        LockState::Unavailable(e) => {
            return Err(io::Error::new(
                e.kind(),
                format!("cannot acquire lock {}: {e}", lock_path.display()),
            ));
        }
    };
    install_signals();
    run_loop(roots, paths, netlink::push_policy, &STOP)
}

fn run_loop(
    roots: &[PathBuf],
    paths: &Paths,
    apply: impl Fn(&[crate::policy::Pair]) -> io::Result<()>,
    stop: &AtomicBool,
) -> io::Result<()> {
    let _pid_guard = PidGuard::create(&paths.pid())?;
    let mut guard = Guard::default();
    let mut paused = paths.is_paused();
    let mut paused_cleared = !paused;
    let mut watcher: Option<Watcher> = None;
    let mut watch_init_logged = false;
    let mut last_stamp: Option<Stamp> = None;
    let mut pending_sync = !paused;
    let mut failed = false;
    let mut next_check = Instant::now();
    let mut reply_after_sync: Option<String> = None;
    let mut status = Status {
        pid: std::process::id(),
        paused,
        action: if paused { "paused" } else { "starting" }.to_string(),
        ..Status::default()
    };
    save_status(paths, &mut status);

    while !stop.load(Ordering::SeqCst) {
        if let Some(request) = take_request(paths) {
            match request.command {
                RequestCommand::Clear => {
                    let mut ok = true;
                    let message;
                    match paths.set_paused() {
                        Err(e) => {
                            ok = false;
                            message = format!("cannot persist paused state: {e}");
                            set_status(paths, &mut status, "error", &message, paused);
                        }
                        Ok(()) => {
                            paused = true;
                            paused_cleared = false;
                            pending_sync = false;
                            watcher = None;
                            guard = Guard::default();
                            reply_after_sync = None;
                            match apply(&[]) {
                                Ok(()) => {
                                    paused_cleared = true;
                                    message = "policy cleared; management paused".to_string();
                                    set_status(paths, &mut status, "paused", &message, true);
                                }
                                Err(e) => {
                                    ok = false;
                                    message =
                                        format!("management paused, but clearing failed: {e}");
                                    set_status(paths, &mut status, "error", &message, true);
                                }
                            }
                            eprintln!("fgp-sync: {message}");
                            next_check =
                                Instant::now() + if paused_cleared { PERIODIC } else { RETRY };
                        }
                    }
                    write_reply(paths, &request.id, ok, &message);
                    continue;
                }
                RequestCommand::Resume => match paths.clear_paused() {
                    Ok(()) => {
                        paused = false;
                        paused_cleared = true;
                        guard = Guard::default();
                        watcher = None;
                        pending_sync = true;
                        failed = false;
                        next_check = Instant::now();
                        reply_after_sync = Some(request.id.clone());
                        set_status(
                            paths,
                            &mut status,
                            "resuming",
                            "manual resume requested",
                            false,
                        );
                    }
                    Err(e) => {
                        let message = format!("cannot clear paused state: {e}");
                        write_reply(paths, &request.id, false, &message);
                        set_status(paths, &mut status, "error", &message, paused);
                        continue;
                    }
                },
                RequestCommand::Once => {
                    if paused {
                        write_reply(
                            paths,
                            &request.id,
                            false,
                            "daemon is paused (use --resume to resume management)",
                        );
                    } else {
                        pending_sync = true;
                        failed = false;
                        next_check = Instant::now();
                        reply_after_sync = Some(request.id.clone());
                    }
                }
            }
        }
        if stop.load(Ordering::SeqCst) {
            break;
        }

        if paused {
            if !paused_cleared && Instant::now() >= next_check {
                match apply(&[]) {
                    Ok(()) => {
                        paused_cleared = true;
                        failed = false;
                        next_check = Instant::now() + PERIODIC;
                        set_status(
                            paths,
                            &mut status,
                            "paused",
                            "policy cleared; management paused",
                            true,
                        );
                    }
                    Err(e) => {
                        failed = true;
                        next_check = Instant::now() + RETRY;
                        let message = format!("clearing while paused failed: {e}");
                        eprintln!("fgp-sync: {message}");
                        set_status(paths, &mut status, "error", &message, true);
                    }
                }
            }
            let remaining = next_check.saturating_duration_since(Instant::now());
            sleep_interruptible(stop, remaining.min(WAIT_SLICE));
            continue;
        }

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
                    if let Some(info) = &info {
                        status.config_path = info.config_path.clone();
                        status.apps = info.apps;
                        status.pairs = info.pairs;
                    }
                    let (name, message) = match action {
                        Action::Applied => {
                            let message = info.as_ref().map_or_else(
                                || "policy applied".to_string(),
                                |info| {
                                    format!(
                                        "{} pair(s) from {} app config(s): applied",
                                        info.pairs, info.apps
                                    )
                                },
                            );
                            eprintln!("fgp-sync: {message}");
                            ("applied", message)
                        }
                        Action::Cleared => {
                            let message = format!(
                                "policy cleared ({})",
                                issue.as_deref().unwrap_or("configuration invalid")
                            );
                            eprintln!("fgp-sync: {message}");
                            ("cleared", message)
                        }
                        Action::Unchanged => ("unchanged", "no change".to_string()),
                        Action::Latched => (
                            "latched",
                            "configuration still invalid or empty; already cleared".to_string(),
                        ),
                    };
                    set_status(paths, &mut status, name, &message, false);
                    if let Some(id) = reply_after_sync.take() {
                        write_reply(paths, &id, true, &message);
                    }
                }
                Err(e) => {
                    failed = true;
                    pending_sync = false;
                    next_check = Instant::now() + RETRY;
                    let message = e.to_string();
                    eprintln!("fgp-sync: sync failed, retrying: {message}");
                    set_status(paths, &mut status, "error", &message, false);
                    if let Some(id) = reply_after_sync.take() {
                        write_reply(paths, &id, false, &message);
                    }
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
            // external process modified it while the daemon was not looking.
            match guard.reconcile(|pairs| apply(pairs)) {
                Ok(_) => {
                    failed = false;
                    next_check = Instant::now() + PERIODIC;
                }
                Err(e) => {
                    let message = format!("periodic reconcile failed, retrying: {e}");
                    eprintln!("fgp-sync: {message}");
                    failed = true;
                    next_check = Instant::now() + RETRY;
                    set_status(paths, &mut status, "error", &message, false);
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
