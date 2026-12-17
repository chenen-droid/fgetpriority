// SPDX-License-Identifier: GPL-2.0-only
//! CLI-side helpers for talking to the running daemon.
use crate::state::{self, Paths, RequestCommand};
use std::fs;
#[cfg(unix)]
use std::io;
use std::thread;
use std::time::{Duration, Instant};

pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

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
    if pid == 0 || !process_alive(pid) {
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
pub fn send_request(paths: &Paths, command: RequestCommand) -> Result<String, String> {
    let pid = daemon_pid(paths).ok_or_else(|| "daemon is not running".to_string())?;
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
            if err.raw_os_error() == Some(libc::ESRCH) {
                let _ = fs::remove_file(&request_path);
                return Err("daemon exited before handling the request".to_string());
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = pid;
    }

    let deadline = Instant::now() + REQUEST_TIMEOUT;
    loop {
        if let Ok(text) = fs::read_to_string(&result_path) {
            if let Some((reply_id, ok, message)) = state::parse_result(&text) {
                if reply_id == id {
                    let _ = fs::remove_file(&result_path);
                    return if ok { Ok(message) } else { Err(message) };
                }
            }
        }
        if Instant::now() >= deadline {
            // Only clean up our own request; never touch another caller's.
            let _ = fs::remove_file(&request_path);
            let _ = fs::remove_file(&result_path);
            return Err("timed out waiting for daemon reply".to_string());
        }
        thread::sleep(Duration::from_millis(25));
    }
}
