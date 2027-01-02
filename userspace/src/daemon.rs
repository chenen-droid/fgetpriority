// SPDX-License-Identifier: GPL-2.0-only
#![cfg(any(target_os = "linux", target_os = "android"))]
use crate::config;
use crate::control::{self, Writer};
use crate::description::{Card, Publisher};
use crate::guard::{Action, Guard, Observation, CONFIRM};
use crate::netlink::{self, NameEntry, PolicyState};
use crate::packages::{self, PackageDb};
use crate::policy::Pair;
use crate::state::{self, NameSync, Paths, RequestCommand, Status};
use crate::sync::{self, ResolveError};
use crate::watch::{Wake, Watcher};
use std::cell::RefCell;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[cfg(test)]
mod tests;

const PERIODIC: Duration = Duration::from_secs(30);
const PERIODIC_MAX: Duration = Duration::from_secs(120);
const RETRY: Duration = Duration::from_secs(2);
const RETRY_MAX: Duration = Duration::from_secs(120);
const DEBOUNCE: Duration = Duration::from_millis(150);
const QUERY_FAILURE_LIMIT: u8 = 3;
const ARM_GRACE: Duration = Duration::from_secs(30);

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

extern "C" fn on_wake(_: libc::c_int) {}

/// The daemon is single threaded. Keep SIGUSR1 pending during work and
/// release it only inside ppoll. One signal can cover many request files.
struct WakeMask {
    previous: libc::sigset_t,
    waiting: libc::sigset_t,
}

impl Drop for WakeMask {
    fn drop(&mut self) {
        unsafe {
            libc::pthread_sigmask(libc::SIG_SETMASK, &self.previous, std::ptr::null_mut());
        }
    }
}

fn install_signals() -> io::Result<WakeMask> {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_signal as *const () as usize;
        sa.sa_flags = 0;
        libc::sigemptyset(&mut sa.sa_mask);
        if libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut()) != 0
            || libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut()) != 0
        {
            return Err(io::Error::last_os_error());
        }
        sa.sa_sigaction = on_wake as *const () as usize;
        if libc::sigaction(libc::SIGUSR1, &sa, std::ptr::null_mut()) != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut blocked = std::mem::zeroed();
        libc::sigemptyset(&mut blocked);
        libc::sigaddset(&mut blocked, libc::SIGUSR1);
        let mut previous = std::mem::zeroed();
        let rc = libc::pthread_sigmask(libc::SIG_BLOCK, &blocked, &mut previous);
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        let mut waiting = previous;
        libc::sigdelset(&mut waiting, libc::SIGUSR1);
        Ok(WakeMask { previous, waiting })
    }
}

#[derive(Clone, Copy)]
struct Timings {
    periodic: Duration,
    periodic_max: Duration,
    retry: Duration,
    debounce: Duration,
    wait_slice: Duration,
    confirm: Duration,
    arm_grace: Duration,
}

impl Default for Timings {
    fn default() -> Self {
        Self {
            periodic: PERIODIC,
            periodic_max: PERIODIC_MAX,
            retry: RETRY,
            debounce: DEBOUNCE,
            // Production ppoll waits for queued signals or inotify; the
            // periodic check itself may back off up to periodic_max.
            wait_slice: PERIODIC_MAX,
            confirm: CONFIRM,
            arm_grace: ARM_GRACE,
        }
    }
}

fn next_idle_period(current: Duration, base: Duration, max: Duration) -> Duration {
    current.checked_mul(2).unwrap_or(max).min(max).max(base)
}

#[cfg(test)]
fn test_timings(periodic: Duration) -> Timings {
    Timings {
        periodic,
        periodic_max: periodic,
        retry: Duration::from_millis(100),
        debounce: Duration::from_millis(40),
        wait_slice: Duration::from_millis(40),
        confirm: Duration::from_millis(20),
        arm_grace: Duration::from_millis(120),
    }
}

struct Backend<'a> {
    apply: &'a dyn Fn(&[Pair]) -> io::Result<()>,
    names: &'a dyn Fn(&[NameEntry]) -> io::Result<()>,
    query: &'a dyn Fn() -> io::Result<PolicyState>,
    layout: Option<(
        &'a crate::btf::Layout,
        &'a dyn Fn(&crate::btf::Layout) -> io::Result<()>,
    )>,
    abi: Option<(
        &'a crate::btf::Abi,
        &'a dyn Fn(&crate::btf::Abi) -> io::Result<()>,
    )>,
    #[cfg(test)]
    watch_builds: Option<&'a std::sync::atomic::AtomicUsize>,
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
        Backend {
            apply: &apply,
            names: &|_| Ok(()),
            query: &|| Err(io::ErrorKind::Unsupported.into()),
            layout: None,
            abi: None,
            #[cfg(test)]
            watch_builds: None,
        },
        stop,
        test_timings(PERIODIC),
        None,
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
    run_loop(
        roots,
        paths,
        Backend {
            apply: &apply,
            names: &|_| Ok(()),
            query: &query,
            layout: None,
            abi: None,
            #[cfg(test)]
            watch_builds: None,
        },
        stop,
        test_timings(periodic),
        None,
    )
}

#[cfg(test)]
pub(crate) fn run_loop_for_test_with_abi(
    roots: &[PathBuf],
    paths: &Paths,
    stop: &AtomicBool,
    apply: impl Fn(&[crate::policy::Pair]) -> io::Result<()>,
    query: impl Fn() -> io::Result<PolicyState>,
    abi: &crate::btf::Abi,
    push_abi: impl Fn(&crate::btf::Abi) -> io::Result<()>,
    arm_grace: Duration,
) -> io::Result<()> {
    let mut timings = test_timings(Duration::from_millis(200));
    timings.arm_grace = arm_grace;
    run_loop(
        roots,
        paths,
        Backend {
            apply: &apply,
            names: &|_| Ok(()),
            query: &query,
            layout: None,
            abi: Some((abi, &push_abi)),
            #[cfg(test)]
            watch_builds: None,
        },
        stop,
        timings,
        None,
    )
}

fn record_kernel_state(
    query: &dyn Fn() -> io::Result<PolicyState>,
    supported: &mut bool,
    observed: &mut Option<PolicyState>,
) -> bool {
    if !*supported {
        return false;
    }
    match query() {
        Ok(state) => {
            *observed = Some(state);
            true
        }
        Err(e) => {
            eprintln!("fgp-sync: kernel state query failed: {e}");
            if e.kind() == io::ErrorKind::Unsupported {
                *supported = false;
                *observed = None;
                eprintln!("fgp-sync: falling back to periodic policy rewrite");
            }
            // Preserve the last known state on transient errors so the card
            // does not flicker while the retry is pending.
            false
        }
    }
}

fn record_after_mutation(
    query: &dyn Fn() -> io::Result<PolicyState>,
    supported: &mut bool,
    observed: &mut Option<PolicyState>,
    query_failures: &mut u8,
    observed_uncertain: &mut bool,
) -> bool {
    if record_kernel_state(query, supported, observed) {
        *query_failures = 0;
        *observed_uncertain = false;
        true
    } else {
        *observed_uncertain = *supported;
        false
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
    names: Vec<NameEntry>,
}

struct SyncOutcome {
    action: Action,
    info: Option<Info>,
    issue: Option<String>,
    missing: bool,
}

#[derive(Default)]
pub(crate) struct PackageCache {
    stamp: Option<config::FileStamp>,
    db: Option<Rc<RefCell<PackageDb>>>,
}

fn next_retry_delay(delay: Duration) -> Duration {
    delay.checked_mul(2).unwrap_or(RETRY_MAX).min(RETRY_MAX)
}

fn schedule_retry(now: Instant, retry_delay: &mut Duration) -> Instant {
    let due = now + *retry_delay;
    *retry_delay = next_retry_delay(*retry_delay);
    due
}

struct NameTable {
    desired: Vec<NameEntry>,
    dirty: bool,
    retry_after: Option<Instant>,
    retry_delay: Duration,
    blocked: Option<String>,
    health: NameSync,
    error: Option<String>,
}

impl Default for NameTable {
    fn default() -> Self {
        Self {
            desired: Vec::new(),
            dirty: false,
            retry_after: None,
            retry_delay: RETRY,
            blocked: None,
            health: NameSync::Ok,
            error: None,
        }
    }
}

impl NameTable {
    fn sync(&mut self, backend: &Backend<'_>, names: &[NameEntry]) -> NameSync {
        if self.desired != names {
            self.desired = names.to_vec();
            self.dirty = true;
        }
        // Explicit sync points (config/package changes, startup, manual
        // requests) clear a permanent block and bypass the failure backoff.
        self.blocked = None;
        self.retry_after = None;
        self.retry_delay = RETRY;
        self.flush(backend, Instant::now())
    }

    fn flush(&mut self, backend: &Backend<'_>, now: Instant) -> NameSync {
        if !self.dirty {
            return self.health;
        }
        if self.blocked.is_some() {
            return NameSync::Degraded;
        }
        if self.retry_after.is_some_and(|due| now < due) {
            return NameSync::Degraded;
        }
        match netlink::submit_names(&self.desired, backend.names) {
            netlink::SubmitStatus::Ok => {
                self.dirty = false;
                self.retry_after = None;
                self.retry_delay = RETRY;
                self.health = NameSync::Ok;
                self.error = None;
            }
            netlink::SubmitStatus::Unsupported => {
                self.dirty = false;
                self.retry_after = None;
                self.retry_delay = RETRY;
                self.health = NameSync::Unsupported;
                self.error = None;
            }
            netlink::SubmitStatus::Permanent(message) => {
                eprintln!("fgp-sync: name table sync blocked: {message}");
                self.blocked = Some(message.clone());
                self.retry_after = None;
                self.health = NameSync::Degraded;
                self.error = Some(message);
            }
            netlink::SubmitStatus::Retryable(message) => {
                eprintln!("fgp-sync: name table sync failed, retrying: {message}");
                self.retry_after = Some(now + self.retry_delay);
                self.retry_delay = next_retry_delay(self.retry_delay);
                self.health = NameSync::Degraded;
                self.error = Some(message);
            }
        }
        self.health
    }

    fn retry(&mut self, backend: &Backend<'_>, now: Instant) -> NameSync {
        self.flush(backend, now)
    }

    fn next_due(&self) -> Option<Instant> {
        if self.dirty && self.blocked.is_none() {
            self.retry_after
        } else {
            None
        }
    }

    fn health(&self) -> NameSync {
        self.health
    }

    fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    fn clear_tables(&mut self, backend: &Backend<'_>) -> io::Result<()> {
        (backend.apply)(&[])?;
        self.sync(backend, &[]);
        Ok(())
    }
}

struct SetupStep<'a, T> {
    value: Option<(&'a T, &'a dyn Fn(&T) -> io::Result<()>)>,
    pending: bool,
    retry_after: Option<Instant>,
    retry_delay: Duration,
    blocked: Option<String>,
    health: NameSync,
    error: Option<String>,
}

impl<'a, T> SetupStep<'a, T> {
    fn new(value: Option<(&'a T, &'a dyn Fn(&T) -> io::Result<()>)>) -> Self {
        Self {
            value,
            pending: value.is_some(),
            retry_after: None,
            retry_delay: RETRY,
            blocked: None,
            health: NameSync::Ok,
            error: None,
        }
    }

    fn due(&self, now: Instant) -> bool {
        self.value.is_some()
            && self.pending
            && self.blocked.is_none()
            && self.retry_after.is_none_or(|due| now >= due)
    }

    fn next_due(&self) -> Option<Instant> {
        if self.pending && self.blocked.is_none() {
            self.retry_after
        } else {
            None
        }
    }

    fn is_degraded(&self) -> bool {
        self.health == NameSync::Degraded
    }

    fn is_unsupported(&self) -> bool {
        self.health == NameSync::Unsupported
    }

    fn record(
        &mut self,
        label: &str,
        now: Instant,
        status: netlink::SubmitStatus,
    ) -> NameSync {
        match status {
            netlink::SubmitStatus::Ok => {
                self.pending = false;
                self.retry_after = None;
                self.retry_delay = RETRY;
                self.health = NameSync::Ok;
                self.error = None;
            }
            netlink::SubmitStatus::Unsupported => {
                self.pending = false;
                self.retry_after = None;
                self.retry_delay = RETRY;
                self.health = NameSync::Unsupported;
                self.error = None;
            }
            netlink::SubmitStatus::Permanent(message) => {
                eprintln!("fgp-sync: kernel {label} sync blocked: {message}");
                self.blocked = Some(message.clone());
                self.retry_after = None;
                self.health = NameSync::Degraded;
                self.error = Some(message);
            }
            netlink::SubmitStatus::Retryable(message) => {
                eprintln!("fgp-sync: kernel {label} sync failed, retrying: {message}");
                self.retry_after = Some(now + self.retry_delay);
                self.retry_delay = next_retry_delay(self.retry_delay);
                self.health = NameSync::Degraded;
                self.error = Some(message);
            }
        }
        self.health
    }
}

struct LayoutRetry<'a> {
    layout: SetupStep<'a, crate::btf::Layout>,
    abi: SetupStep<'a, crate::btf::Abi>,
}

impl<'a> LayoutRetry<'a> {
    fn new(
        layout: Option<(
            &'a crate::btf::Layout,
            &'a dyn Fn(&crate::btf::Layout) -> io::Result<()>,
        )>,
        abi: Option<(
            &'a crate::btf::Abi,
            &'a dyn Fn(&crate::btf::Abi) -> io::Result<()>,
        )>,
    ) -> Self {
        Self {
            layout: SetupStep::new(layout),
            abi: SetupStep::new(abi),
        }
    }

    fn flush(&mut self, now: Instant) -> NameSync {
        // The ABI must reach the kernel before policy commits; layout offsets
        // only affect the zero-width guard, so send it first.
        if self.abi.due(now) {
            if let Some((abi, push)) = self.abi.value {
                let status = netlink::submit_abi(abi, |abi| push(abi));
                self.abi.record("ABI", now, status);
            }
        }
        if self.layout.due(now) {
            if let Some((layout, push)) = self.layout.value {
                let status = netlink::submit_layout(layout, |layout| push(layout));
                self.layout.record("layout", now, status);
            }
        }
        self.health()
    }

    fn next_due(&self) -> Option<Instant> {
        match (self.abi.next_due(), self.layout.next_due()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn health(&self) -> NameSync {
        if self.layout.is_degraded() || self.abi.is_degraded() {
            NameSync::Degraded
        } else if self.layout.is_unsupported() || self.abi.is_unsupported() {
            NameSync::Unsupported
        } else {
            NameSync::Ok
        }
    }

    fn errors(&self) -> Vec<(&'static str, &str)> {
        let mut out = Vec::new();
        if let Some(error) = self.abi.error.as_deref() {
            out.push(("abi", error));
        }
        if let Some(error) = self.layout.error.as_deref() {
            out.push(("layout", error));
        }
        out
    }

    /// Stop automatic SET_ABI attempts without recording a permanent error
    /// (kernel already armed, old kernel, or arm circuit breaker engaged).
    fn abi_disable(&mut self) {
        self.abi.pending = false;
        self.abi.retry_after = None;
        self.abi.blocked = None;
        self.abi.health = NameSync::Ok;
        self.abi.error = None;
    }

    fn abi_rearm(&mut self) -> bool {
        if self.abi.value.is_none() {
            return false;
        }
        self.abi.pending = true;
        self.abi.retry_after = None;
        self.abi.retry_delay = RETRY;
        self.abi.blocked = None;
        self.abi.health = NameSync::Ok;
        self.abi.error = None;
        true
    }
}

/// .arm_attempt bookkeeping and the post-arm grace deadline. The marker is
/// written before an automatic or manual SET_ABI and removed once the attempt
/// settles (success after the grace window, rejected, or unsupported).
struct ArmControl {
    /// boot_id currently written to .arm_attempt; None means no marker is
    /// owned (armed at startup, old kernel, or circuit-breaker blocked).
    marker_boot: Option<String>,
    /// True while automatic arming must stay suppressed (stale marker from a
    /// previous boot, unreadable boot id, or a missing ABI payload).
    blocked: bool,
    /// Legacy kernel module (no runtime-ABI awareness): its hooks are active
    /// without SET_ABI, so an ABI submission error must not block policy.
    legacy: bool,
    grace_deadline: Option<Instant>,
}

impl ArmControl {
    fn new() -> Self {
        Self {
            marker_boot: None,
            blocked: false,
            legacy: false,
            grace_deadline: None,
        }
    }

    /// Policy commits are rejected while hooks are unarmed; skip them while
    /// the ABI step is still pending, permanently rejected, or suppressed.
    fn policy_blocked(&self, layout: Option<&LayoutRetry<'_>>) -> bool {
        self.blocked
            || (!self.legacy
                && layout.is_some_and(|lr| lr.abi.pending || lr.abi.blocked.is_some()))
    }

    fn flush_layout(
        &mut self,
        layout: Option<&mut LayoutRetry<'_>>,
        paths: &Paths,
        timings: &Timings,
        now: Instant,
    ) {
        let Some(lr) = layout else {
            return;
        };
        let abi_attempted = self.marker_boot.is_some() && lr.abi.due(now);
        lr.flush(now);
        if !abi_attempted {
            return;
        }
        if !lr.abi.pending {
            if lr.abi.health == NameSync::Ok {
                self.grace_deadline = Some(now + timings.arm_grace);
            } else {
                remove_file_if_exists(&paths.arm_attempt());
            }
            self.marker_boot = None;
        } else if lr.abi.blocked.is_some() {
            remove_file_if_exists(&paths.arm_attempt());
            self.marker_boot = None;
        }
    }

    fn wake_at(&self, base: Instant) -> Instant {
        self.grace_deadline.map_or(base, |due| base.min(due))
    }

    fn expire_grace(
        &mut self,
        layout: Option<&mut LayoutRetry<'_>>,
        query: &dyn Fn() -> io::Result<PolicyState>,
        paths: &Paths,
        retry: Duration,
        now: Instant,
    ) {
        let Some(due) = self.grace_deadline else {
            return;
        };
        if now < due {
            return;
        }
        match query() {
            Ok(state) => {
                remove_file_if_exists(&paths.arm_attempt());
                self.grace_deadline = None;
                if !state.abi.armed {
                    // Armed state disappeared during the grace window: stop
                    // automatic retries and treat arming as blocked.
                    self.blocked = true;
                    if let Some(lr) = layout {
                        lr.abi_disable();
                    }
                }
            }
            Err(_) => {
                // Cannot confirm arming; keep the marker and recheck soon.
                self.grace_deadline = Some(now + retry);
            }
        }
    }
}

fn remove_file_if_exists(path: &Path) {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => eprintln!("fgp-sync: cannot remove {}: {e}", path.display()),
    }
}

fn run_retries(
    names: &mut NameTable,
    layout: Option<&mut LayoutRetry<'_>>,
    arm: &mut ArmControl,
    paths: &Paths,
    timings: &Timings,
    backend: &Backend<'_>,
    now: Instant,
) {
    names.retry(backend, now);
    arm.flush_layout(layout, paths, timings, now);
}

fn clear_tables_gated(
    names: &mut NameTable,
    backend: &Backend<'_>,
    arm: &ArmControl,
    layout: Option<&LayoutRetry<'_>>,
) -> io::Result<()> {
    if !arm.policy_blocked(layout) {
        (backend.apply)(&[])?;
    }
    names.sync(backend, &[]);
    Ok(())
}

fn wake_deadline(
    names: &NameTable,
    layout: Option<&LayoutRetry<'_>>,
    arm: &ArmControl,
    next_check: Instant,
) -> Instant {
    let base = retry_deadline(names, layout).map_or(next_check, |due| due.min(next_check));
    arm.wake_at(base)
}

fn retry_deadline(names: &NameTable, layout: Option<&LayoutRetry<'_>>) -> Option<Instant> {
    let mut due = names.next_due();
    if let Some(layout_due) = layout.and_then(LayoutRetry::next_due) {
        due = Some(due.map_or(layout_due, |d| d.min(layout_due)));
    }
    due
}

fn combined_name_sync(names: &NameTable, layout: Option<&LayoutRetry<'_>>) -> NameSync {
    let names_health = names.health();
    let layout_health = layout.map_or(NameSync::Ok, LayoutRetry::health);
    if names_health == NameSync::Degraded || layout_health == NameSync::Degraded {
        NameSync::Degraded
    } else if names_health == NameSync::Unsupported {
        NameSync::Unsupported
    } else {
        NameSync::Ok
    }
}

fn name_layout_failure(names: &NameTable, layout: Option<&LayoutRetry<'_>>) -> Option<String> {
    let mut parts = Vec::new();
    if names.health() == NameSync::Degraded {
        parts.push(format!(
            "name table sync failed: {}",
            names.error().unwrap_or("unknown error")
        ));
    }
    if let Some(layout) = layout {
        for (label, error) in layout.errors() {
            parts.push(format!("{label} sync failed: {error}"));
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("; "))
    }
}

fn policy_failure_reply(
    action: &str,
    names: &NameTable,
    layout: Option<&LayoutRetry<'_>>,
) -> Option<String> {
    name_layout_failure(names, layout).map(|detail| format!("policy {action} but {detail}"))
}

fn sync_reply(
    action: &str,
    message: &str,
    names: &NameTable,
    layout: Option<&LayoutRetry<'_>>,
) -> (bool, String) {
    match policy_failure_reply(action, names, layout) {
        Some(failure) => (false, failure),
        None => (true, message.to_string()),
    }
}

impl PackageCache {
    fn load_base_with(
        &mut self,
        stamp: Option<config::FileStamp>,
        load: impl FnOnce() -> Result<PackageDb, String>,
    ) -> Result<Rc<RefCell<PackageDb>>, String> {
        if let Some(current) = &stamp {
            if self.stamp.as_ref() == Some(current) {
                if let Some(db) = &self.db {
                    return Ok(Rc::clone(db));
                }
            }
        }
        match load() {
            Ok(db) => {
                let db = Rc::new(RefCell::new(db));
                self.stamp = stamp;
                self.db = Some(Rc::clone(&db));
                Ok(db)
            }
            Err(e) => {
                self.stamp = None;
                self.db = None;
                Err(e)
            }
        }
    }

    fn load_for_rules_with(
        &mut self,
        rules: &crate::hma::HmaRules,
        stamp: Option<config::FileStamp>,
        load: impl FnOnce() -> Result<PackageDb, String>,
        load_system: impl FnOnce(&mut PackageDb) -> bool,
    ) -> Result<Rc<RefCell<PackageDb>>, String> {
        let db = self.load_base_with(stamp, load)?;
        let needs_system = {
            let guard = db.borrow();
            rules.needs_system_flags(&guard) && !guard.has_system_flags()
        };
        if needs_system {
            let mut guard = db.borrow_mut();
            if !load_system(&mut guard) {
                guard.invalidate_system_flags();
                return Err("cannot load system package flags".to_string());
            }
        }
        Ok(db)
    }

    pub(crate) fn load_for_rules(
        &mut self,
        rules: &crate::hma::HmaRules,
    ) -> Result<Rc<RefCell<PackageDb>>, String> {
        let stamp = config::file_stamp(Path::new(config::PACKAGES_LIST));
        self.load_for_rules_with(rules, stamp, packages::load_base, |db| {
            db.load_system_flags()
        })
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn load_with(
        &mut self,
        stamp: Option<config::FileStamp>,
        load: impl FnOnce() -> Result<PackageDb, String>,
    ) -> Result<Rc<RefCell<PackageDb>>, String> {
        self.load_base_with(stamp, load)
    }
}

fn observe(
    result: Result<sync::Resolved, ResolveError>,
    info: &mut Option<Info>,
    issue: &mut Option<String>,
) -> Observation {
    // Only the final observation may publish metadata. In particular, a
    // transient empty file must not affect either table during confirmation.
    *info = None;
    match result {
        Ok(resolved) => {
            let path = resolved.config_path.display().to_string();
            let empty = resolved.is_empty_scope();
            *info = Some(Info {
                apps: resolved.apps,
                pairs: resolved.pairs.len(),
                config_path: path.clone(),
                names: resolved.names,
            });
            if empty {
                let message = format!("configuration has no scoped apps ({path})");
                *issue = Some(message.clone());
                Observation::Empty(message)
            } else {
                *issue = None;
                Observation::Rules(resolved.pairs)
            }
        }
        Err(ResolveError::Config(message) | ResolveError::Missing(message)) => {
            *issue = Some(message.clone());
            Observation::Invalid(message)
        }
        Err(ResolveError::Other(message)) => {
            *issue = Some(message.clone());
            Observation::Failure(message)
        }
    }
}

fn sync_confirmed(
    guard: &mut Guard,
    names: &mut NameTable,
    backend: &Backend<'_>,
    confirm: Duration,
    mut resolve: impl FnMut() -> Result<sync::Resolved, ResolveError>,
) -> io::Result<SyncOutcome> {
    let mut info = None;
    let mut issue = None;
    let mut missing = false;
    let action = guard.process(
        || {
            let result = resolve();
            missing = matches!(result, Err(ResolveError::Missing(_)));
            observe(result, &mut info, &mut issue)
        },
        backend.apply,
        confirm,
    )?;
    // Name-only changes also matter when the pairs are unchanged.
    let _ = names.sync(backend, info.as_ref().map_or(&[], |i| i.names.as_slice()));
    Ok(SyncOutcome {
        action,
        info,
        issue,
        missing,
    })
}

fn make_watcher(roots: &[PathBuf]) -> io::Result<Watcher> {
    let dirs = config::list_app_dirs(roots);
    watcher_for(&dirs)
}

fn watcher_for(dirs: &[PathBuf]) -> io::Result<Watcher> {
    Watcher::with_files(dirs, &[PathBuf::from(config::PACKAGES_LIST)])
}

fn sleep_interruptible(
    stop: &AtomicBool,
    duration: Duration,
    mask: Option<&libc::sigset_t>,
) -> io::Result<()> {
    if !stop.load(Ordering::SeqCst) {
        if let Err(e) = Watcher::wait_for(None, duration, mask) {
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }
    Ok(())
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

fn save_status(paths: &Paths, status: &mut Status, stamp: bool) {
    if stamp {
        status.stamp_now();
    }
    if let Some(previous) = Status::read(paths) {
        if previous.same_persistent(status) && (!stamp || previous.updated == status.updated) {
            return;
        }
    }
    if let Err(e) = status.write(paths) {
        eprintln!("fgp-sync: cannot write status file: {e}");
    }
}

fn refresh_name_sync(
    paths: &Paths,
    status: &mut Status,
    names: &NameTable,
    layout: Option<&LayoutRetry<'_>>,
) {
    let health = combined_name_sync(names, layout);
    if status.name_sync != health {
        status.name_sync = health;
        save_status(paths, status, false);
    }
}

fn mark_paused(paths: &Paths, status: &mut Status, stamp: bool) {
    set_status(
        paths,
        status,
        "paused",
        "policy cleared; management paused",
        true,
        stamp,
    );
}

fn set_status(
    paths: &Paths,
    status: &mut Status,
    action: &str,
    message: &str,
    paused: bool,
    stamp: bool,
) {
    if action == "paused" {
        status.config_path.clear();
        status.config_missing = false;
        status.apps = 0;
        status.pairs = 0;
    }
    status.action = action.to_string();
    status.message = message.to_string();
    status.paused = paused;
    save_status(paths, status, stamp);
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
    let _lock = match control::writer(paths) {
        Ok(Writer::Daemon(_)) => return Ok(()),
        Ok(Writer::Direct(file)) => file,
        Err(e) => {
            return Err(io::Error::new(
                e.kind(),
                format!("cannot acquire lock {}: {e}", paths.lock().display()),
            ))
        }
    };
    let signals = install_signals()?;
    let mut client = netlink::Client::new();
    let blob = match crate::btf::load_blob() {
        Ok(data) => Some(data),
        Err(e) => {
            // Non-RANDSTRUCT kernels may already have the natural layout
            // ready, in which case missing BTF is harmless.
            let ready = client
                .query_state()
                .is_ok_and(|state| state.zwc.layout_ready);
            if !ready {
                eprintln!("fgp-sync: kernel layout unavailable: {e}");
            }
            None
        }
    };
    let (layout, abi) = match blob.as_ref() {
        Some(data) => {
            let (layout, abi) = crate::btf::parse_layout_and_abi(data);
            if layout.is_none() {
                let ready = client
                    .query_state()
                    .is_ok_and(|state| state.zwc.layout_ready);
                if !ready {
                    eprintln!("fgp-sync: kernel layout unavailable: BTF parse failed");
                }
            }
            if abi.is_none() {
                eprintln!("fgp-sync: kernel ABI layout unavailable: BTF parse failed");
            }
            (layout, abi)
        }
        None => (None, None),
    };
    let client = RefCell::new(client);
    let push_layout = |layout: &crate::btf::Layout| client.borrow_mut().push_layout(layout);
    let push_layout: &dyn Fn(&crate::btf::Layout) -> io::Result<()> = &push_layout;
    let push_abi = |abi: &crate::btf::Abi| client.borrow_mut().push_abi(abi);
    let push_abi: &dyn Fn(&crate::btf::Abi) -> io::Result<()> = &push_abi;
    let result = run_loop(
        roots,
        paths,
        Backend {
            apply: &|pairs| client.borrow_mut().push_policy(pairs),
            names: &|names| client.borrow_mut().push_names(names),
            query: &|| client.borrow_mut().query_state(),
            layout: layout.as_ref().map(|layout| (layout, push_layout)),
            abi: abi.as_ref().map(|abi| (abi, push_abi)),
            #[cfg(test)]
            watch_builds: None,
        },
        &STOP,
        Timings::default(),
        Some(&signals.waiting),
    );
    Publisher::new(paths).update(Card::stopped());
    result
}

fn run_loop(
    roots: &[PathBuf],
    paths: &Paths,
    backend: Backend<'_>,
    stop: &AtomicBool,
    timings: Timings,
    wait_mask: Option<&libc::sigset_t>,
) -> io::Result<()> {
    let apply = backend.apply;
    let query = backend.query;
    let module_version = state::module_version_code(paths);
    let mut names = NameTable::default();
    let mut layout_retry = (backend.layout.is_some() || backend.abi.is_some())
        .then(|| LayoutRetry::new(backend.layout, backend.abi));
    purge_control_files(paths);
    let _pid_guard = PidGuard::create(&paths.pid())?;

    let mut arm = ArmControl::new();
    match query() {
        Ok(state) if state.abi.aware && state.abi.armed => {
            // Init self-test armed the hooks; nothing to upload and the
            // circuit-breaker marker must stay untouched.
            if let Some(layout) = layout_retry.as_mut() {
                layout.abi_disable();
            }
        }
        Ok(state) if state.abi.aware && !state.abi.armed => {
            if backend.abi.is_none() {
                // No ABI payload can ever be validated; keep policy commits
                // off so they do not loop on -EINVAL.
                arm.blocked = true;
                if let Some(layout) = layout_retry.as_mut() {
                    layout.abi_disable();
                }
            } else {
                match (state::boot_id(), paths.arm_attempt_boot()) {
                    (Some(boot), None) => arm.marker_boot = Some(boot),
                    (Some(boot), Some(prev)) if prev == boot => {
                        arm.marker_boot = Some(boot);
                    }
                    _ => {
                        // A previous boot died while arming hooks (or the
                        // boot id is unreadable): skip automatic arming.
                        arm.blocked = true;
                        if let Some(layout) = layout_retry.as_mut() {
                            layout.abi_disable();
                        }
                    }
                }
            }
        }
        Ok(_) => {
            arm.legacy = true;
        }
        Err(e) if e.kind() == io::ErrorKind::Unsupported => {
            arm.legacy = true;
        }
        Err(_) => match (state::boot_id(), paths.arm_attempt_boot()) {
            (Some(boot), None) => arm.marker_boot = Some(boot),
            (Some(boot), Some(prev)) if prev == boot => arm.marker_boot = Some(boot),
            _ => {
                arm.blocked = true;
                if let Some(layout) = layout_retry.as_mut() {
                    layout.abi_disable();
                }
            }
        },
    }
    if let Some(boot) = arm.marker_boot.clone() {
        if let Err(e) = state::write_atomic(&paths.arm_attempt(), &format!("{boot}\n")) {
            eprintln!("fgp-sync: cannot write arm attempt marker: {e}");
            arm.blocked = true;
            arm.marker_boot = None;
            if let Some(layout) = layout_retry.as_mut() {
                layout.abi_disable();
            }
        }
    }
    // Send the runtime ABI and layout before the first policy/name sync so
    // the kernel never arms hooks with guessed offsets.
    if layout_retry.is_some() {
        arm.flush_layout(layout_retry.as_mut(), paths, &timings, Instant::now());
    }
    let mut guard = Guard::default();
    let mut paused = paths.is_paused();
    let mut paused_cleared = !paused;
    let mut watcher: Option<Watcher> = None;
    let mut watch_init_logged = false;
    let mut last_stamp: Option<Stamp> = None;
    let mut pending_sync = !paused;
    let mut failed = false;
    let mut retry_delay = timings.retry;
    let mut next_check = Instant::now();
    let mut idle_period = timings.periodic;
    let mut reply_after_sync: Vec<String> = Vec::new();
    let mut query_supported = true;
    let mut observed: Option<PolicyState> = None;
    let mut query_failures: u8 = 0;
    let mut observed_uncertain = false;
    let mut display = Publisher::new(paths);
    let mut package_cache = PackageCache::default();
    let initial_blocked = arm.policy_blocked(layout_retry.as_ref());
    let initial_message = if initial_blocked && !paused {
        if arm.blocked {
            "kernel hooks inactive: automatic arming skipped for safety (tap Action to retry)"
                .to_string()
        } else if let Some(reason) = layout_retry
            .as_ref()
            .and_then(|lr| lr.abi.blocked.as_deref().or(lr.abi.error.as_deref()))
        {
            format!("kernel hooks inactive: {reason}")
        } else {
            "kernel hooks inactive (tap Action to retry)".to_string()
        }
    } else {
        String::new()
    };
    let mut status = Status {
        pid: std::process::id(),
        paused,
        action: if paused {
            "paused"
        } else if initial_blocked {
            "error"
        } else {
            "starting"
        }
        .to_string(),
        message: initial_message,
        name_sync: combined_name_sync(&names, layout_retry.as_ref()),
        ..Status::default()
    };
    save_status(paths, &mut status, false);

    while !stop.load(Ordering::SeqCst) {
        cleanup_old_results(paths);
        arm.expire_grace(
            layout_retry.as_mut(),
            query,
            paths,
            timings.retry,
            Instant::now(),
        );
        let requests = take_requests(paths);
        if !requests.is_empty() {
            idle_period = timings.periodic;
        }
        for request in requests {
            match request.command {
                RequestCommand::Clear => {
                    let mut ok = true;
                    let message;
                    let reply_message;
                    match paths.set_paused() {
                        Err(e) => {
                            ok = false;
                            message = format!("cannot persist paused state: {e}");
                            reply_message = message.clone();
                            set_status(paths, &mut status, "error", &message, paused, false);
                        }
                        Ok(()) => {
                            paused = true;
                            paused_cleared = false;
                            pending_sync = false;
                            guard = Guard::default();
                            for id in reply_after_sync.drain(..) {
                                write_reply(paths, &id, false, "superseded by clear request");
                            }
                            match clear_tables_gated(
                                &mut names,
                                &backend,
                                &arm,
                                layout_retry.as_ref(),
                            ) {
                                Ok(()) => {
                                    paused_cleared = true;
                                    message = "policy cleared; management paused".to_string();
                                    reply_message = name_layout_failure(
                                        &names,
                                        layout_retry.as_ref(),
                                    )
                                    .map_or_else(
                                        || message.clone(),
                                        |detail| {
                                            ok = false;
                                            format!("policy cleared but {detail}")
                                        },
                                    );
                                    record_after_mutation(
                                        query,
                                        &mut query_supported,
                                        &mut observed,
                                        &mut query_failures,
                                        &mut observed_uncertain,
                                    );
                                    status.name_sync = combined_name_sync(
                                        &names,
                                        layout_retry.as_ref(),
                                    );
                                    set_status(
                                        paths,
                                        &mut status,
                                        "paused",
                                        &message,
                                        true,
                                        true,
                                    );
                                }
                                Err(e) => {
                                    ok = false;
                                    observed = None;
                                    observed_uncertain = false;
                                    message =
                                        format!("management paused, but clearing failed: {e}");
                                    reply_message = message.clone();
                                    set_status(paths, &mut status, "error", &message, true, false);
                                }
                            }
                            failed = false;
                            retry_delay = timings.retry;
                            eprintln!("fgp-sync: {reply_message}");
                            next_check = Instant::now()
                                + if paused_cleared {
                                    if observed_uncertain && query_supported {
                                        timings.retry
                                    } else {
                                        timings.periodic
                                    }
                                } else {
                                    timings.retry
                                };
                        }
                    }
                    write_reply(paths, &request.id, ok, &reply_message);
                }
                RequestCommand::Resume => match paths.clear_paused() {
                    Ok(()) => {
                        paused = false;
                        paused_cleared = true;
                        guard = Guard::default();
                        if arm.policy_blocked(layout_retry.as_ref()) {
                            pending_sync = false;
                            next_check = Instant::now();
                            let message = "management resumed, but kernel hooks are inactive (tap Action to retry arming)";
                            write_reply(paths, &request.id, false, message);
                            set_status(paths, &mut status, "error", message, false, false);
                        } else {
                            pending_sync = true;
                            failed = false;
                            retry_delay = timings.retry;
                            next_check = Instant::now();
                            reply_after_sync.push(request.id.clone());
                            set_status(
                                paths,
                                &mut status,
                                "resuming",
                                "manual resume requested",
                                false,
                                false,
                            );
                        }
                    }
                    Err(e) => {
                        let message = format!("cannot clear paused state: {e}");
                        write_reply(paths, &request.id, false, &message);
                        set_status(paths, &mut status, "error", &message, paused, false);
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
                    } else if arm.policy_blocked(layout_retry.as_ref()) {
                        write_reply(
                            paths,
                            &request.id,
                            false,
                            "kernel hooks are inactive (tap Action to retry arming)",
                        );
                    } else {
                        pending_sync = true;
                        failed = false;
                        retry_delay = timings.retry;
                        next_check = Instant::now();
                        reply_after_sync.push(request.id.clone());
                    }
                }
                RequestCommand::Arm => {
                    let now = Instant::now();
                    let probe = query();
                    match probe {
                        Ok(s) if s.abi.armed => {
                            write_reply(paths, &request.id, true, "kernel hooks already armed");
                        }
                        Ok(s) if !s.abi.aware => {
                            write_reply(
                                paths,
                                &request.id,
                                false,
                                "kernel does not support runtime ABI arming",
                            );
                        }
                        Ok(_) => {
                            let prepared = layout_retry
                                .as_ref()
                                .is_some_and(|lr| lr.abi.value.is_some());
                            if !prepared {
                                write_reply(
                                    paths,
                                    &request.id,
                                    false,
                                    "kernel ABI layout unavailable",
                                );
                            } else {
                                match state::boot_id() {
                                    None => {
                                        write_reply(
                                            paths,
                                            &request.id,
                                            false,
                                            "cannot read kernel boot id",
                                        );
                                    }
                                    Some(boot) => {
                                        if let Err(e) = state::write_atomic(
                                            &paths.arm_attempt(),
                                            &format!("{boot}\n"),
                                        ) {
                                            write_reply(
                                                paths,
                                                &request.id,
                                                false,
                                                &format!("cannot write arm attempt marker: {e}"),
                                            );
                                        } else {
                                            arm.blocked = false;
                                            arm.grace_deadline = None;
                                            if let Some(lr) = layout_retry.as_mut() {
                                                let _ = lr.abi_rearm();
                                            }
                                            arm.marker_boot = Some(boot);
                                            arm.flush_layout(
                                                layout_retry.as_mut(),
                                                paths,
                                                &timings,
                                                now,
                                            );
                                            let (ok, message) = match layout_retry.as_ref() {
                                                Some(lr) if !lr.abi.pending => {
                                                    if lr.abi.health == NameSync::Ok {
                                                        failed = false;
                                                        retry_delay = timings.retry;
                                                        next_check = now;
                                                        if !paused {
                                                            pending_sync = true;
                                                        }
                                                        (true, "kernel hooks armed".to_string())
                                                    } else {
                                                        (
                                                            true,
                                                            "kernel does not support runtime ABI arming"
                                                                .to_string(),
                                                        )
                                                    }
                                                }
                                                Some(lr) => {
                                                    if let Some(reason) = lr.abi.blocked.as_deref()
                                                    {
                                                        (
                                                            false,
                                                            format!(
                                                                "kernel ABI sync rejected: {reason}"
                                                            ),
                                                        )
                                                    } else {
                                                        let reason = lr
                                                            .abi
                                                            .error
                                                            .as_deref()
                                                            .unwrap_or("kernel ABI sync failed");
                                                        (
                                                            false,
                                                            format!(
                                                                "kernel ABI sync failed, retry scheduled: {reason}"
                                                            ),
                                                        )
                                                    }
                                                }
                                                None => (
                                                    false,
                                                    "kernel ABI sync unavailable".to_string(),
                                                ),
                                            };
                                            status.name_sync = combined_name_sync(
                                                &names,
                                                layout_retry.as_ref(),
                                            );
                                            write_reply(paths, &request.id, ok, &message);
                                        }
                                    }
                                }
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::Unsupported => {
                            write_reply(
                                paths,
                                &request.id,
                                false,
                                "kernel does not support runtime ABI arming",
                            );
                        }
                        Err(e) => {
                            write_reply(
                                paths,
                                &request.id,
                                false,
                                &format!("cannot query kernel state: {e}"),
                            );
                        }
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
                    match clear_tables_gated(
                        &mut names,
                        &backend,
                        &arm,
                        layout_retry.as_ref(),
                    ) {
                        Ok(()) => {
                            paused_cleared = true;
                            failed = false;
                            retry_delay = timings.retry;
                            record_after_mutation(
                                query,
                                &mut query_supported,
                                &mut observed,
                                &mut query_failures,
                                &mut observed_uncertain,
                            );
                            idle_period = timings.periodic;
                            next_check = Instant::now()
                                + if observed_uncertain && query_supported {
                                    timings.retry
                                } else {
                                    idle_period
                                };
                            status.name_sync =
                                combined_name_sync(&names, layout_retry.as_ref());
                            mark_paused(paths, &mut status, true);
                        }
                        Err(e) => {
                            failed = true;
                            observed = None;
                            observed_uncertain = false;
                            idle_period = timings.periodic;
                            next_check = schedule_retry(Instant::now(), &mut retry_delay);
                            let message = format!("clearing while paused failed: {e}");
                            eprintln!("fgp-sync: {message}");
                            set_status(paths, &mut status, "error", &message, true, false);
                        }
                    }
                } else if query_supported {
                    match query() {
                        Ok(state) => {
                            if state.count != 0 {
                                match clear_tables_gated(
                        &mut names,
                        &backend,
                        &arm,
                        layout_retry.as_ref(),
                    ) {
                                    Ok(()) => {
                                        record_after_mutation(
                                            query,
                                            &mut query_supported,
                                            &mut observed,
                                            &mut query_failures,
                                            &mut observed_uncertain,
                                        );
                                        failed = false;
                                        retry_delay = timings.retry;
                                        idle_period = timings.periodic;
                                        next_check = Instant::now()
                                            + if observed_uncertain && query_supported {
                                                timings.retry
                                            } else {
                                                idle_period
                                            };
                                        status.name_sync =
                                            combined_name_sync(&names, layout_retry.as_ref());
                                        mark_paused(paths, &mut status, true);
                                    }
                                    Err(e) => {
                                        observed = None;
                                        observed_uncertain = false;
                                        idle_period = timings.periodic;
                                        next_check = schedule_retry(Instant::now(), &mut retry_delay);
                                        let message = format!("clearing while paused failed: {e}");
                                        eprintln!("fgp-sync: {message}");
                                        set_status(paths, &mut status, "error", &message, true, false);
                                    }
                                }
                            } else {
                                observed = Some(state);
                                observed_uncertain = false;
                                query_failures = 0;
                                if status.action == "error" {
                                    mark_paused(paths, &mut status, false);
                                }
                                idle_period = next_idle_period(
                                    idle_period,
                                    timings.periodic,
                                    timings.periodic_max,
                                );
                                next_check = Instant::now() + idle_period;
                            }
                        }
                        Err(e) => {
                            eprintln!("fgp-sync: kernel state query failed: {e}");
                            if e.kind() == io::ErrorKind::Unsupported {
                                query_supported = false;
                                observed = None;
                                observed_uncertain = false;
                                query_failures = 0;
                                eprintln!("fgp-sync: falling back to periodic policy rewrite");
                                idle_period = timings.periodic;
                                next_check = Instant::now() + idle_period;
                            } else {
                                query_failures = query_failures.saturating_add(1);
                                if query_failures < QUERY_FAILURE_LIMIT {
                                    next_check = Instant::now() + timings.retry;
                                } else {
                                    query_failures = 0;
                                    eprintln!(
                                        "fgp-sync: kernel state query failed repeatedly; rewriting empty policy"
                                    );
                                    match clear_tables_gated(
                        &mut names,
                        &backend,
                        &arm,
                        layout_retry.as_ref(),
                    ) {
                                        Ok(()) => {
                                            failed = false;
                                            retry_delay = timings.retry;
                                            observed_uncertain = true;
                                            if status.action == "error" {
                                                status.name_sync = combined_name_sync(
                                                    &names,
                                                    layout_retry.as_ref(),
                                                );
                                                mark_paused(paths, &mut status, true);
                                            }
                                            idle_period = next_idle_period(
                                                idle_period,
                                                timings.periodic,
                                                timings.periodic_max,
                                            );
                                            next_check = Instant::now() + idle_period;
                                        }
                                        Err(e) => {
                                            failed = true;
                                            observed = None;
                                            observed_uncertain = false;
                                            idle_period = timings.periodic;
                                            next_check =
                                                schedule_retry(Instant::now(), &mut retry_delay);
                                            let message = format!(
                                                "clearing while paused failed: {e}"
                                            );
                                            eprintln!("fgp-sync: {message}");
                                            set_status(
                                                paths,
                                                &mut status,
                                                "error",
                                                &message,
                                                true,
                                                false,
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else {
                    // Old kernel without GET_STATE: periodically rewrite the
                    // empty table so external writers cannot leave one active
                    // while management is paused.
                    match clear_tables_gated(
                        &mut names,
                        &backend,
                        &arm,
                        layout_retry.as_ref(),
                    ) {
                        Ok(()) => {
                            failed = false;
                            retry_delay = timings.retry;
                            if status.action == "error" {
                                status.name_sync =
                                    combined_name_sync(&names, layout_retry.as_ref());
                                mark_paused(paths, &mut status, true);
                            }
                            idle_period = next_idle_period(
                                idle_period,
                                timings.periodic,
                                timings.periodic_max,
                            );
                            next_check = Instant::now() + idle_period;
                        }
                        Err(e) => {
                            failed = true;
                            observed = None;
                            observed_uncertain = false;
                            idle_period = timings.periodic;
                            next_check = schedule_retry(Instant::now(), &mut retry_delay);
                            let message = format!("clearing while paused failed: {e}");
                            eprintln!("fgp-sync: {message}");
                            set_status(paths, &mut status, "error", &message, true, false);
                        }
                    }
                }
            }
            let now = Instant::now();
            run_retries(
                &mut names,
                layout_retry.as_mut(),
                &mut arm,
                paths,
                &timings,
                &backend,
                now,
            );
            refresh_name_sync(paths, &mut status, &names, layout_retry.as_ref());
            display.update(Card::snapshot_with_name_sync(
                &status,
                paused_cleared,
                observed,
                module_version,
                status.name_sync,
            ));
            let wake_at = wake_deadline(&names, layout_retry.as_ref(), &arm, next_check);
            let remaining = wake_at.saturating_duration_since(now);
            sleep_interruptible(stop, remaining.min(timings.wait_slice), wait_mask)?;
            continue;
        }

        if pending_sync && arm.policy_blocked(layout_retry.as_ref()) {
            pending_sync = false;
        }
        if pending_sync {
            if watcher.is_none() {
                match make_watcher(roots) {
                    Ok(w) => {
                        for message in w.errors() {
                            eprintln!("fgp-sync: watch unavailable: {message}");
                        }
                        watcher = Some(w);
                        #[cfg(test)]
                        if let Some(builds) = backend.watch_builds {
                            builds.fetch_add(1, Ordering::SeqCst);
                        }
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
            let result = sync_confirmed(&mut guard, &mut names, &backend, timings.confirm, || {
                sync::resolve_with_rules(roots, |rules| package_cache.load_for_rules(rules))
            });
            match result {
                Ok(SyncOutcome {
                    action,
                    info,
                    issue,
                    missing: config_missing,
                }) => {
                    status.config_missing = config_missing;
                    last_stamp = Some(stamp);
                    failed = false;
                    retry_delay = timings.retry;
                    pending_sync = false;
                    idle_period = timings.periodic;
                    next_check = Instant::now() + idle_period;
                    let mutated = matches!(action, Action::Applied | Action::Cleared);
                    if let Some(info) = &info {
                        status.config_path = info.config_path.clone();
                        status.apps = info.apps;
                        status.pairs = info.pairs;
                    } else {
                        // A confirmed missing/invalid config has no current counts.
                        status.config_path.clear();
                        status.apps = 0;
                        status.pairs = 0;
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
                        record_after_mutation(
                            query,
                            &mut query_supported,
                            &mut observed,
                            &mut query_failures,
                            &mut observed_uncertain,
                        );
                        if observed_uncertain && query_supported {
                            next_check = Instant::now() + timings.retry;
                        }
                    }
                    status.name_sync = combined_name_sync(&names, layout_retry.as_ref());
                    let (reply_ok, reply_message) =
                        sync_reply(name, &message, &names, layout_retry.as_ref());
                    set_status(paths, &mut status, name, &message, false, mutated);
                    for id in reply_after_sync.drain(..) {
                        write_reply(paths, &id, reply_ok, &reply_message);
                    }
                }
                Err(e) => {
                    failed = true;
                    pending_sync = false;
                    last_stamp = Some(stamp);
                    idle_period = timings.periodic;
                    next_check = schedule_retry(Instant::now(), &mut retry_delay);
                    observed = None;
                    observed_uncertain = false;
                    let message = e.to_string();
                    eprintln!("fgp-sync: sync failed, retrying: {message}");
                    status.name_sync = combined_name_sync(&names, layout_retry.as_ref());
                    set_status(paths, &mut status, "error", &message, false, false);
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
            let stamp = current_stamp(roots);
            let stamp_changed = last_stamp.as_ref() != Some(&stamp);
            if stamp_changed {
                last_stamp = Some(stamp);
                if !arm.policy_blocked(layout_retry.as_ref()) {
                    failed = false;
                    retry_delay = timings.retry;
                    pending_sync = true;
                    idle_period = timings.periodic;
                    next_check = Instant::now();
                    continue;
                }
            }
            if failed {
                pending_sync = true;
                idle_period = timings.periodic;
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
                        let matched =
                            observed == Some(state) && state.count as usize == desired_len;
                        let recovered =
                            observed_uncertain && state.count as usize == desired_len;
                        if matched || recovered {
                            observed = Some(state);
                            observed_uncertain = false;
                            query_failures = 0;
                            failed = false;
                            retry_delay = timings.retry;
                            // Keep checking quickly while waiting for the first
                            // HMA config to appear; otherwise back off while idle.
                            let max = if last_stamp
                                .as_ref()
                                .is_some_and(|stamp| stamp.config_path.is_none())
                            {
                                timings.periodic
                            } else {
                                timings.periodic_max
                            };
                            idle_period = next_idle_period(idle_period, timings.periodic, max);
                            next_check = Instant::now() + idle_period;
                        } else if arm.policy_blocked(layout_retry.as_ref()) {
                            observed = Some(state);
                            observed_uncertain = false;
                            query_failures = 0;
                            failed = false;
                            retry_delay = timings.retry;
                            idle_period = next_idle_period(
                                idle_period,
                                timings.periodic,
                                timings.periodic_max,
                            );
                            next_check = Instant::now() + idle_period;
                        } else {
                            match guard.reconcile(apply) {
                                Ok(_) => {
                                    record_after_mutation(
                                        query,
                                        &mut query_supported,
                                        &mut observed,
                                        &mut query_failures,
                                        &mut observed_uncertain,
                                    );
                                    failed = false;
                                    retry_delay = timings.retry;
                                    idle_period = timings.periodic;
                                    next_check = Instant::now()
                                        + if observed_uncertain && query_supported {
                                            timings.retry
                                        } else {
                                            idle_period
                                        };
                                }
                                Err(e) => {
                                    observed = None;
                                    observed_uncertain = false;
                                    let message =
                                        format!("periodic reconcile failed, retrying: {e}");
                                    eprintln!("fgp-sync: {message}");
                                    failed = true;
                                    idle_period = timings.periodic;
                                    next_check = schedule_retry(Instant::now(), &mut retry_delay);
                                    set_status(paths, &mut status, "error", &message, false, false);
                                }
                            }
                        }
                        handled = true;
                    }
                    Err(e) => {
                        eprintln!("fgp-sync: kernel state query failed: {e}");
                        if e.kind() == io::ErrorKind::Unsupported {
                            query_supported = false;
                            observed = None;
                            observed_uncertain = false;
                            query_failures = 0;
                            eprintln!("fgp-sync: falling back to periodic policy rewrite");
                            idle_period = timings.periodic;
                        } else {
                            query_failures = query_failures.saturating_add(1);
                            if query_failures < QUERY_FAILURE_LIMIT {
                                // Keep the last known state and retry the query
                                // soon instead of re-uploading the whole table.
                                next_check = Instant::now() + timings.retry;
                                handled = true;
                            } else {
                                query_failures = 0;
                                eprintln!(
                                    "fgp-sync: kernel state query failed repeatedly; falling back to policy rewrite"
                                );
                                observed_uncertain = true;
                                idle_period = timings.periodic;
                            }
                        }
                    }
                }
            }
            if !handled && !arm.policy_blocked(layout_retry.as_ref()) {
                match guard.reconcile(apply) {
                    Ok(_) => {
                        failed = false;
                        retry_delay = timings.retry;
                        idle_period = timings.periodic;
                        next_check = Instant::now() + idle_period;
                    }
                    Err(e) => {
                        observed = None;
                        observed_uncertain = false;
                        let message = format!("periodic reconcile failed, retrying: {e}");
                        eprintln!("fgp-sync: {message}");
                        failed = true;
                        idle_period = timings.periodic;
                        next_check = schedule_retry(Instant::now(), &mut retry_delay);
                        set_status(paths, &mut status, "error", &message, false, false);
                    }
                }
            } else if !handled {
                idle_period =
                    next_idle_period(idle_period, timings.periodic, timings.periodic_max);
                next_check = Instant::now() + idle_period;
            }
        }

        let now = Instant::now();
        let arm_was_blocked = arm.policy_blocked(layout_retry.as_ref());
        run_retries(
            &mut names,
            layout_retry.as_mut(),
            &mut arm,
            paths,
            &timings,
            &backend,
            now,
        );
        if arm_was_blocked && !arm.policy_blocked(layout_retry.as_ref()) {
            pending_sync = true;
            next_check = now;
        }
        refresh_name_sync(paths, &mut status, &names, layout_retry.as_ref());
        display.update(Card::snapshot_with_name_sync(
            &status,
            true,
            observed,
            module_version,
            status.name_sync,
        ));
        let wake_at = wake_deadline(&names, layout_retry.as_ref(), &arm, next_check);
        let remaining = wake_at.saturating_duration_since(now);
        let timeout = remaining.min(timings.wait_slice);
        match Watcher::wait_for(watcher.as_ref(), timeout, wait_mask) {
            Ok(Wake::Changed) => {
                sleep_interruptible(stop, timings.debounce, wait_mask)?;
                pending_sync = true;
                failed = false;
                retry_delay = timings.retry;
                idle_period = timings.periodic;
                next_check = Instant::now();
            }
            Ok(Wake::Reattach) => {
                watcher = None;
                pending_sync = true;
                idle_period = timings.periodic;
            }
            Ok(Wake::Timeout) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if watcher.is_none() => return Err(e),
            Err(e) => {
                eprintln!("fgp-sync: watch error: {e}");
                watcher = None;
                pending_sync = true;
                idle_period = timings.periodic;
            }
        }
    }
    Ok(())
}
