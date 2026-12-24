// SPDX-License-Identifier: GPL-2.0-only
mod config;
mod control;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod daemon;
mod guard;
mod hma;
mod netlink;
mod packages;
mod policy;
mod presets;
mod state;
mod sync;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod watch;

use guard::CONFIRM;
use state::{Paths, RequestCommand};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;
use sync::{ResolveError, Resolved};

const USAGE: &str =
    "usage: fgp-sync [--once | --dump | --daemon | --clear | --resume | --status]\n\
  --clear   clear the active table and pause daemon management until --resume\n\
  --resume  resume daemon management and apply the current configuration\n\
  --status  read-only diagnostics: daemon state, pause flag, last sync, config summary\n\
  --once    resolve config and apply once (default); routes through a running daemon\n\
  --dump    read-only; print resolved caller/target appId pairs\n\
  --daemon  keep watching HMA-OSS config and re-sync";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    Once,
    Dump,
    Daemon,
    Clear,
    Resume,
    Status,
}

fn parse_command(args: &[String]) -> Result<Option<Command>, String> {
    let mut mode = None;
    for arg in args {
        let picked = match arg.as_str() {
            "--help" | "-h" => return Ok(None),
            "--once" => Command::Once,
            "--dump" => Command::Dump,
            "--daemon" => Command::Daemon,
            "--clear" => Command::Clear,
            "--resume" => Command::Resume,
            "--status" => Command::Status,
            other => return Err(format!("unknown argument: {other}")),
        };
        if let Some(previous) = mode {
            if previous != picked {
                return Err("conflicting mode arguments".to_string());
            }
        } else {
            mode = Some(picked);
        }
    }
    Ok(Some(mode.unwrap_or(Command::Once)))
}

fn roots() -> Vec<PathBuf> {
    vec![PathBuf::from("/data/misc"), PathBuf::from("/data/system")]
}

fn needs_confirm(result: &Result<Resolved, ResolveError>) -> bool {
    matches!(result, Err(ResolveError::Config(_)))
        || matches!(result, Ok(resolved) if resolved.is_empty_scope())
}

/// One-shot mode confirms a failed/empty observation before clearing, so a
/// transient write in progress is not mistaken for a broken configuration.
fn confirm_once(
    first: Result<Resolved, ResolveError>,
    grace: Duration,
    reload: impl FnOnce() -> Result<Resolved, ResolveError>,
) -> Result<Resolved, ResolveError> {
    if needs_confirm(&first) {
        if !grace.is_zero() {
            thread::sleep(grace);
        }
        reload()
    } else {
        first
    }
}

fn print_dump(resolved: &Resolved) {
    println!("# config: {}", resolved.config_path.display());
    println!(
        "# packages: {}, pairs: {}",
        resolved.packages,
        resolved.pairs.len()
    );
    for pair in &resolved.pairs {
        println!("{} {}", pair.caller, pair.target);
    }
}

fn push_names_best_effort(names: &[netlink::NameEntry]) {
    if let Err(e) = netlink::push_names(names) {
        if e.kind() != std::io::ErrorKind::Unsupported {
            eprintln!("fgp-sync: name table sync failed: {e}");
        }
    }
}

fn run_once_direct(dump: bool) -> ExitCode {
    if dump {
        return match sync::resolve(&roots()) {
            Ok(resolved) => {
                print_dump(&resolved);
                ExitCode::SUCCESS
            }
            Err(ResolveError::Config(message)) | Err(ResolveError::Other(message)) => {
                eprintln!("fgp-sync: {message}");
                ExitCode::FAILURE
            }
        };
    }
    let roots = roots();
    let result = confirm_once(sync::resolve(&roots), CONFIRM, || sync::resolve(&roots));
    match result {
        Ok(resolved) => {
            push_names_best_effort(&resolved.names);
            match netlink::push_policy(&resolved.pairs) {
                Ok(()) => {
                    if resolved.is_empty_scope() {
                        eprintln!("fgp-sync: policy cleared (configuration has no scoped apps)");
                    } else {
                        eprintln!(
                            "fgp-sync: {} pair(s) from {} app config(s): applied",
                            resolved.pairs.len(),
                            resolved.apps
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("fgp-sync: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Err(ResolveError::Config(message)) => {
            eprintln!("fgp-sync: {message}");
            // Revoke any stale table instead of leaving old rules active.
            push_names_best_effort(&[]);
            match netlink::push_policy(&[]) {
                Ok(()) => {
                    eprintln!("fgp-sync: stale policy cleared");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("fgp-sync: clearing stale policy failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Err(ResolveError::Other(message)) => {
            eprintln!("fgp-sync: {message}");
            ExitCode::FAILURE
        }
    }
}

fn command_once(paths: &Paths) -> ExitCode {
    // The pause marker is persistent and authoritative even when no daemon is
    // running; --once must never bypass it with a direct kernel write.
    if paths.is_paused() {
        eprintln!("fgp-sync: management is paused (use --resume to resume)");
        return ExitCode::FAILURE;
    }
    if control::daemon_pid(paths).is_some() {
        match control::send_request(paths, RequestCommand::Once) {
            Ok(message) => {
                if message.is_empty() {
                    eprintln!("fgp-sync: daemon sync complete");
                } else {
                    eprintln!("fgp-sync: daemon: {message}");
                }
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("fgp-sync: {message}");
                ExitCode::FAILURE
            }
        }
    } else {
        run_once_direct(false)
    }
}

fn command_clear(paths: &Paths) -> ExitCode {
    if control::daemon_pid(paths).is_some() {
        return match control::send_request(paths, RequestCommand::Clear) {
            Ok(message) => {
                eprintln!("fgp-sync: {message}");
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("fgp-sync: {message}");
                ExitCode::FAILURE
            }
        };
    }
    push_names_best_effort(&[]);
    let push = netlink::push_policy(&[]);
    let paused = paths.set_paused();
    match (push, paused) {
        (Ok(()), Ok(())) => {
            eprintln!("fgp-sync: policy cleared; management paused (use --resume to resume)");
            ExitCode::SUCCESS
        }
        (Err(e), _) => {
            eprintln!("fgp-sync: clearing failed: {e}");
            ExitCode::FAILURE
        }
        (Ok(()), Err(e)) => {
            eprintln!("fgp-sync: policy cleared, but cannot persist paused state: {e}");
            ExitCode::FAILURE
        }
    }
}

fn command_resume(paths: &Paths) -> ExitCode {
    if control::daemon_pid(paths).is_some() {
        return match control::send_request(paths, RequestCommand::Resume) {
            Ok(message) => {
                eprintln!("fgp-sync: daemon: {message}");
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("fgp-sync: {message}");
                ExitCode::FAILURE
            }
        };
    }
    if let Err(e) = paths.clear_paused() {
        eprintln!("fgp-sync: cannot clear paused state: {e}");
        return ExitCode::FAILURE;
    }
    eprintln!("fgp-sync: management resumed (daemon not running; applying once)");
    run_once_direct(false)
}

fn print_status(paths: &Paths) {
    match control::daemon_pid(paths) {
        Some(pid) => println!("daemon: running (pid {pid})"),
        None => println!("daemon: not running"),
    }
    let paused = paths.is_paused();
    println!(
        "paused: {}",
        if paused {
            "yes (manual clear; use --resume)"
        } else {
            "no"
        }
    );
    match state::Status::read(paths) {
        Some(status) => {
            println!("last_update_unix: {}", status.updated);
            println!("last_action: {}", status.action);
            if !status.message.is_empty() {
                println!("last_message: {}", status.message);
            }
            if !status.config_path.is_empty() {
                println!("config_path: {}", status.config_path);
                println!("last_apps: {}", status.apps);
                println!("last_pairs: {}", status.pairs);
            }
        }
        None => println!("status_file: none"),
    }
    match sync::resolve(&roots()) {
        Ok(resolved) if resolved.is_empty_scope() => {
            println!(
                "config_now: empty scope ({})",
                resolved.config_path.display()
            );
        }
        Ok(resolved) => println!(
            "config_now: {} pair(s) from {} app config(s) ({})",
            resolved.pairs.len(),
            resolved.apps,
            resolved.config_path.display()
        ),
        Err(ResolveError::Config(message)) => println!("config_now: invalid: {message}"),
        Err(ResolveError::Other(message)) => println!("config_now: unavailable: {message}"),
    }
    match netlink::query_state() {
        Ok(state) => println!(
            "kernel_state: generation={} count={}",
            state.generation, state.count
        ),
        Err(e) => println!("kernel_state: unavailable ({e})"),
    }
}

fn reset_sigpipe() {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

fn main() -> ExitCode {
    reset_sigpipe();
    let args: Vec<String> = env::args().skip(1).collect();
    let command = match parse_command(&args) {
        Ok(Some(command)) => command,
        Ok(None) => {
            eprintln!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(message) => {
            eprintln!("fgp-sync: {message}");
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let paths = Paths::default_module();
    match command {
        Command::Clear => command_clear(&paths),
        Command::Resume => command_resume(&paths),
        Command::Status => {
            print_status(&paths);
            ExitCode::SUCCESS
        }
        Command::Once => command_once(&paths),
        Command::Dump => run_once_direct(true),
        Command::Daemon => {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                daemon::run(&roots(), &paths)
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            {
                eprintln!("fgp-sync: --daemon requires Linux or Android");
                ExitCode::FAILURE
            }
        }
    }
}

#[cfg(test)]
mod tests;
