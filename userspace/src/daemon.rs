// SPDX-License-Identifier: GPL-2.0-only
#![cfg(any(target_os = "linux", target_os = "android"))]
use crate::config;
use crate::guard::{Action, Guard, Observation, CONFIRM};
use crate::netlink::{self, PolicyState};
use crate::packages::{self, PackageDb};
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
use std::time::{Duration, Instant};

const PERIODIC: Duration = Duration::from_secs(30);
const RETRY: Duration = Duration::from_secs(2);
const DEBOUNCE: Duration = Duration::from_millis(150);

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

#[derive(Clone, Copy)]
struct Timings {
    periodic: Duration,
    retry: Duration,
    debounce: Duration,
    wait_slice: Duration,
    confirm: Duration,
}

impl Default for Timings {
    fn default() -> Self {
        Self {
            periodic: PERIODIC,
            retry: RETRY,
            debounce: DEBOUNCE,
            // Production waits are interrupted by signals, so allow the full
            // periodic interval without timer-driven idle wakeups.
            wait_slice: PERIODIC,
            confirm: CONFIRM,
        }
    }
}

#[cfg(test)]
fn test_timings(periodic: Duration) -> Timings {
    Timings {
        periodic,
        retry: Duration::from_millis(100),
        debounce: Duration::from_millis(40),
        wait_slice: Duration::from_millis(40),
        confirm: Duration::from_millis(20),
    }
}

#[cfg(test)]
pub(crate) fn run_loop_for_test(
    roots: &[PathBuf],
    paths: &Paths,
    stop: &AtomicBool,
    apply: impl Fn(&[crate::policy::Pair]) -> io::Result<()>,
) -> io::Result<()> {
    run_loop(
        roots,
        paths,
        apply,
        || {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "no kernel state query",
            ))
        },
        stop,
        test_timings(PERIODIC),
    )
}

#[cfg(test)]
pub(crate) fn run_loop_for_test_with_query(
    roots: &[PathBuf],
    paths: &Paths,
    stop: &AtomicBool,
    apply: impl Fn(&[crate::policy::Pair]) -> io::Result<()>,
    query: impl Fn() -> io::Result<PolicyState>,
    periodic: Duration,
) -> io::Result<()> {
    run_loop(roots, paths, apply, query, stop, test_timings(periodic))
}

fn record_kernel_state(
    query: &impl Fn() -> io::Result<PolicyState>,
    supported: &mut bool,
    observed: &mut Option<PolicyState>,
) {
    if !*supported {
        return;
    }
    match query() {
        Ok(state) => *observed = Some(state),
        Err(e) => {
            eprintln!("fgp-sync: kernel state query failed: {e}");
            if e.kind() == io::ErrorKind::Unsupported {
                *supported = false;
                eprintln!("fgp-sync: falling back to periodic policy rewrite");
            }
            *observed = None;
        }
    }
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

#[derive(Default)]
pub(crate) struct PackageCache {
    stamp: Option<config::FileStamp>,
    db: Option<PackageDb>,
    names_sent: Option<Vec<netlink::NameEntry>>,
}

fn sync_names(cache: &mut PackageCache, names: &[netlink::NameEntry]) {
    if cache.names_sent.as_deref() == Some(names) {
        return;
    }
    match netlink::push_names(names) {
        Ok(()) => cache.names_sent = Some(names.to_vec()),
        Err(e) if e.kind() == io::ErrorKind::Unsupported => {
            cache.names_sent = Some(names.to_vec());
        }
        Err(e) => eprintln!("fgp-sync: package name table sync failed: {e}"),
    }
}

impl PackageCache {
    fn load(&mut self) -> Result<PackageDb, String> {
        let stamp = config::file_stamp(Path::new(config::PACKAGES_LIST));
        self.load_with(stamp, packages::load)
    }

    pub(crate) fn load_with(
        &mut self,
        stamp: Option<config::FileStamp>,
        load: impl FnOnce() -> Result<PackageDb, String>,
    ) -> Result<PackageDb, String> {
        if let Some(current) = &stamp {
            if self.stamp.as_ref() == Some(current) {
                if let Some(db) = &self.db {
                    return Ok(db.clone());
                }
            }
        }
        match load() {
            Ok(db) => {
                self.stamp = stamp;
                self.db = Some(db.clone());
                Ok(db)
            }
            Err(e) => {
                self.stamp = None;
                self.db = None;
                Err(e)
            }
        }
    }
}

fn observe(
    roots: &[PathBuf],
    cache: &mut PackageCache,
    info: &mut Option<Info>,
    issue: &mut Option<String>,
) -> Observation {
    match sync::resolve_with(roots, || cache.load()) {
        Ok(resolved) => {
            sync_names(cache, &resolved.names);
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
    Watcher::new(&dirs)
}

/// Sleep until `duration` elapses or a signal arrives (poll with no fds is
/// interrupted by signals because handlers are installed without SA_RESTART).
fn sleep_interruptible(stop: &AtomicBool, duration: Duration) {
    let deadline = Instant::now() + duration;
    while !stop.load(Ordering::SeqCst) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let ms = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
        let rc = unsafe { libc::poll(std::ptr::null_mut(), 0, ms) };
        if rc < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                return;
            }
            break;
        }
        if rc == 0 {
            break;
        }
    }
}

/// Remove all control files left over from a previous daemon instance.
/// The lock guarantees no live daemon owns them; replaying an old request
/// (for example a resume queued before a crash) could undo a later --clear.
fn purge_control_files(paths: &Paths) {
    for path in paths
        .pending_requests()
        .into_iter()
        .chain(paths.pending_results())
    {
        let _ = fs::remove_file(path);
    }
}

fn cleanup_old_results(paths: &Paths) {
    for path in paths.pending_results() {
        let stale = fs::metadata(&path)
            .and_then(|meta| meta.modified())
            .ok()
            .and_then(|modified| modified.elapsed().ok())
            .is_some_and(|age| age > Duration::from_secs(60));
        if stale {
            let _ = fs::remove_file(path);
        }
    }
}

fn take_requests(paths: &Paths) -> Vec<state::Request> {
    let now = state::now_ms();
    let mut requests = Vec::new();
    for path in paths.pending_requests() {
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(_) => {
                let _ = fs::remove_file(&path);
                continue;
            }
        };
        let _ = fs::remove_file(&path);
        match state::parse_request(&text) {
            Some(request) if state::request_is_fresh(&request, now) => requests.push(request),
            Some(_) => eprintln!("fgp-sync: ignoring stale control request"),
            None => eprintln!("fgp-sync: ignoring malformed control request"),
        }
    }
    requests.sort_by(|a, b| {
        a.submitted_ms
            .cmp(&b.submitted_ms)
            .then_with(|| a.id.cmp(&b.id))
    });
    requests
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
    run_loop(
        roots,
        paths,
        netlink::push_policy,
        netlink::query_state,
        &STOP,
        Timings::default(),
    )
}

fn run_loop(
    roots: &[PathBuf],
    paths: &Paths,
    apply: impl Fn(&[crate::policy::Pair]) -> io::Result<()>,
    query: impl Fn() -> io::Result<PolicyState>,
    stop: &AtomicBool,
    timings: Timings,
) -> io::Result<()> {
    purge_control_files(paths);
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
    let mut reply_after_sync: Vec<String> = Vec::new();
    let mut query_supported = true;
    let mut observed: Option<PolicyState> = None;
    let mut package_cache = PackageCache::default();
    let mut status = Status {
        pid: std::process::id(),
        paused,
        action: if paused { "paused" } else { "starting" }.to_string(),
        ..Status::default()
    };
    save_status(paths, &mut status);

    while !stop.load(Ordering::SeqCst) {
        cleanup_old_results(paths);
        for request in take_requests(paths) {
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
                            for id in reply_after_sync.drain(..) {
                                write_reply(paths, &id, false, "superseded by clear request");
                            }
                            match apply(&[]) {
                                Ok(()) => {
                                    paused_cleared = true;
                                    message = "policy cleared; management paused".to_string();
                                    record_kernel_state(
                                        &query,
                                        &mut query_supported,
                                        &mut observed,
                                    );
                                    set_status(paths, &mut status, "paused", &message, true);
                                }
                                Err(e) => {
                                    ok = false;
                                    observed = None;
                                    message =
                                        format!("management paused, but clearing failed: {e}");
                                    set_status(paths, &mut status, "error", &message, true);
                                }
                            }
                            eprintln!("fgp-sync: {message}");
                            next_check = Instant::now()
                                + if paused_cleared {
                                    timings.periodic
                                } else {
                                    timings.retry
                                };
                        }
                    }
                    write_reply(paths, &request.id, ok, &message);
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
                        reply_after_sync.push(request.id.clone());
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
                        reply_after_sync.push(request.id.clone());
                    }
                }
            }
        }
        if stop.load(Ordering::SeqCst) {
            break;
        }

        if paused {
            if Instant::now() >= next_check {
                if !paused_cleared {
                    match apply(&[]) {
                        Ok(()) => {
                            paused_cleared = true;
                            failed = false;
                            record_kernel_state(&query, &mut query_supported, &mut observed);
                            next_check = Instant::now() + timings.periodic;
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
                            observed = None;
                            next_check = Instant::now() + timings.retry;
                            let message = format!("clearing while paused failed: {e}");
                            eprintln!("fgp-sync: {message}");
                            set_status(paths, &mut status, "error", &message, true);
                        }
                    }
                } else if query_supported {
                    match query() {
                        Ok(state) => {
                            if state.count != 0 {
                                match apply(&[]) {
                                    Ok(()) => {
                                        record_kernel_state(
                                            &query,
                                            &mut query_supported,
                                            &mut observed,
                                        );
                                        next_check = Instant::now() + timings.periodic;
                                        set_status(
                                            paths,
                                            &mut status,
                                            "paused",
                                            "policy cleared; management paused",
                                            true,
                                        );
                                    }
                                    Err(e) => {
                                        observed = None;
                                        next_check = Instant::now() + timings.retry;
                                        let message = format!("clearing while paused failed: {e}");
                                        eprintln!("fgp-sync: {message}");
                                        set_status(paths, &mut status, "error", &message, true);
                                    }
                                }
                            } else {
                                observed = Some(state);
                                next_check = Instant::now() + timings.periodic;
                            }
                        }
                        Err(e) => {
                            eprintln!("fgp-sync: kernel state query failed: {e}");
                            if e.kind() == io::ErrorKind::Unsupported {
                                query_supported = false;
                                eprintln!("fgp-sync: falling back to periodic policy rewrite");
                            }
                            observed = None;
                            next_check = Instant::now() + timings.periodic;
                        }
                    }
                } else {
                    next_check = Instant::now() + timings.periodic;
                }
            }
            let remaining = next_check.saturating_duration_since(Instant::now());
            sleep_interruptible(stop, remaining.min(timings.wait_slice));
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
                || observe(roots, &mut package_cache, &mut info, &mut issue),
                |pairs| apply(pairs),
                timings.confirm,
            );
            match result {
                Ok(action) => {
                    last_stamp = Some(stamp);
                    failed = false;
                    pending_sync = false;
                    next_check = Instant::now() + timings.periodic;
                    let mutated = matches!(action, Action::Applied | Action::Cleared);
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
                    if mutated {
                        record_kernel_state(&query, &mut query_supported, &mut observed);
                    }
                    set_status(paths, &mut status, name, &message, false);
                    for id in reply_after_sync.drain(..) {
                        write_reply(paths, &id, true, &message);
                    }
                }
                Err(e) => {
                    failed = true;
                    pending_sync = false;
                    next_check = Instant::now() + timings.retry;
                    observed = None;
                    let message = e.to_string();
                    eprintln!("fgp-sync: sync failed, retrying: {message}");
                    set_status(paths, &mut status, "error", &message, false);
                    for id in reply_after_sync.drain(..) {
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
            // Local inputs are unchanged. If the kernel exposes GET_STATE, only
            // re-apply when its generation/count shows the table drifted;
            // otherwise fall back to periodic policy rewrite.
            let mut handled = false;
            if query_supported {
                match query() {
                    Ok(state) => {
                        let desired_len = guard.desired_len().unwrap_or(0);
                        if observed == Some(state) && state.count as usize == desired_len {
                            failed = false;
                            next_check = Instant::now() + timings.periodic;
                        } else {
                            match guard.reconcile(|pairs| apply(pairs)) {
                                Ok(_) => {
                                    record_kernel_state(
                                        &query,
                                        &mut query_supported,
                                        &mut observed,
                                    );
                                    failed = false;
                                    next_check = Instant::now() + timings.periodic;
                                }
                                Err(e) => {
                                    observed = None;
                                    let message =
                                        format!("periodic reconcile failed, retrying: {e}");
                                    eprintln!("fgp-sync: {message}");
                                    failed = true;
                                    next_check = Instant::now() + timings.retry;
                                    set_status(paths, &mut status, "error", &message, false);
                                }
                            }
                        }
                        handled = true;
                    }
                    Err(e) => {
                        eprintln!("fgp-sync: kernel state query failed: {e}");
                        if e.kind() == io::ErrorKind::Unsupported {
                            query_supported = false;
                            eprintln!("fgp-sync: falling back to periodic policy rewrite");
                        }
                        observed = None;
                    }
                }
            }
            if !handled {
                match guard.reconcile(|pairs| apply(pairs)) {
                    Ok(_) => {
                        failed = false;
                        next_check = Instant::now() + timings.periodic;
                    }
                    Err(e) => {
                        observed = None;
                        let message = format!("periodic reconcile failed, retrying: {e}");
                        eprintln!("fgp-sync: {message}");
                        failed = true;
                        next_check = Instant::now() + timings.retry;
                        set_status(paths, &mut status, "error", &message, false);
                    }
                }
            }
        }

        if let Some(w) = watcher.as_ref() {
            let remaining = next_check.saturating_duration_since(Instant::now());
            let timeout = remaining.min(timings.wait_slice);
            match w.wait(timeout) {
                Ok(Wake::Changed) => {
                    sleep_interruptible(stop, timings.debounce);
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
            sleep_interruptible(stop, remaining.min(timings.wait_slice));
        }
    }
    Ok(())
}
