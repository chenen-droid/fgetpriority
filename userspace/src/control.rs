// SPDX-License-Identifier: GPL-2.0-only
//! Serialize daemon and direct CLI writers and route requests to the lock owner.
use crate::state::{self, Paths, RequestCommand};
use std::fs::{self, File, TryLockError};
use std::io;
use std::thread;
use std::time::{Duration, Instant};

pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const POLL_START: Duration = Duration::from_millis(20);
const POLL_MAX: Duration = Duration::from_millis(200);

fn next_poll_delay(delay: Duration) -> Duration {
    delay.checked_mul(2).unwrap_or(POLL_MAX).min(POLL_MAX)
}

/// An open, exclusively locked file grants direct write access. A busy lock
/// with no published PID is also normal while a CLI writes or a daemon starts.
pub enum Writer {
    Direct(File),
    Daemon(u32),
}

pub fn writer(paths: &Paths) -> io::Result<Writer> {
    let mut options = File::options();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(paths.lock())?;
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let mut poll = POLL_START;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(Writer::Direct(file)),
            Err(TryLockError::Error(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(TryLockError::Error(e)) => return Err(e),
            Err(TryLockError::WouldBlock) => {}
        }
        if let Some(pid) = daemon_pid(paths) {
            return Ok(Writer::Daemon(pid));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "writer lock busy"));
        }
        thread::sleep(poll.min(remaining));
        poll = next_poll_delay(poll);
    }
}

fn process_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 {
            return true;
        }
        io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

pub fn daemon_pid(paths: &Paths) -> Option<u32> {
    let text = fs::read_to_string(paths.pid()).ok()?;
    let pid: u32 = text.trim().parse().ok()?;
    if pid == 0 || pid == std::process::id() || !process_alive(pid) {
        return None;
    }
    #[cfg(target_os = "android")]
    {
        if let Ok(comm) = fs::read_to_string(format!("/proc/{pid}/comm")) {
            if comm.trim() != "fgp-sync" {
                return None;
            }
        }
    }
    Some(pid)
}

fn unique_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{nanos}", std::process::id())
}

/// Send a control request to the running daemon and wait for its reply.
/// Each request uses its own files so concurrent CLI calls cannot overwrite
/// or consume each other's requests and replies.
pub fn send_request(paths: &Paths, pid: u32, command: RequestCommand) -> Result<String, String> {
    let id = unique_id();
    let request_path = paths.request_for(&id);
    let result_path = paths.result_for(&id);
    state::write_atomic(
        &request_path,
        &state::render_request(&id, command, state::now_ms()),
    )
    .map_err(|e| format!("cannot write control request: {e}"))?;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGUSR1) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            let _ = fs::remove_file(&request_path);
            return Err(format!("cannot wake daemon: {err}"));
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = pid;
    }

    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let mut poll = POLL_START;
    loop {
        if let Ok(text) = fs::read_to_string(&result_path) {
            if let Some((reply_id, ok, message)) = state::parse_result(&text) {
                if reply_id == id {
                    let _ = fs::remove_file(&result_path);
                    return if ok { Ok(message) } else { Err(message) };
                }
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            // Only clean up our own request; never touch another caller's.
            // A late result written afterwards is ignored by this client and
            // removed by the daemon's normal 60s result cleanup.
            let _ = fs::remove_file(&request_path);
            let _ = fs::remove_file(&result_path);
            return Err("timed out waiting for daemon reply".to_string());
        }
        thread::sleep(poll.min(remaining));
        poll = next_poll_delay(poll);
    }
}
