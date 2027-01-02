// SPDX-License-Identifier: GPL-2.0-only
mod btf;
mod config;
mod control;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod daemon;
#[cfg(any(target_os = "linux", target_os = "android", test))]
mod description;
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
use state::{NameSync, Paths, RequestCommand};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;
use sync::{ResolveError, Resolved};

const USAGE: &str =
    "usage: fgp-sync [--once | --dump | --daemon | --clear | --resume | --status | --status-brief]\n\
  --clear   clear the active table and pause daemon management until --resume\n\
  --resume  resume daemon management and apply the current configuration\n\
  --status  read-only diagnostics: daemon state, pause flag, last sync, config summary\n\
  --status-brief  live daemon/kernel and last sync as key=value, no config resolution\n\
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
    StatusBrief,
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
            "--status-brief" => Command::StatusBrief,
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
    matches!(
        result,
        Err(ResolveError::Config(_) | ResolveError::Missing(_))
    ) || matches!(result, Ok(resolved) if resolved.is_empty_scope())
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

fn submit(pairs: &[policy::Pair], names: &[netlink::NameEntry]) -> std::io::Result<()> {
    let blob = match btf::load_blob() {
        Ok(data) => Some(data),
        Err(e) => {
            // Non-RANDSTRUCT kernels may already have the natural layout
            // ready, in which case missing BTF is harmless.
            let ready = netlink::query_state().is_ok_and(|state| state.zwc.layout_ready);
            if !ready {
                eprintln!("fgp-sync: kernel layout unavailable: {e}");
            }
            None
        }
    };
    if let Some(data) = blob.as_ref() {
        match btf::parse_abi(data) {
            Ok(abi) => match netlink::submit_abi(&abi, netlink::push_abi) {
                netlink::SubmitStatus::Ok | netlink::SubmitStatus::Unsupported => {}
                netlink::SubmitStatus::Retryable(message)
                | netlink::SubmitStatus::Permanent(message) => {
                    return Err(std::io::Error::other(format!(
                        "kernel ABI sync failed: {message}"
                    )));
                }
            },
            Err(e) => eprintln!("fgp-sync: kernel ABI layout unavailable: {e}"),
        }
        match btf::parse_layout(data) {
            Ok(layout) => match netlink::submit_layout(&layout, netlink::push_layout) {
                netlink::SubmitStatus::Ok | netlink::SubmitStatus::Unsupported => {}
                netlink::SubmitStatus::Retryable(message)
                | netlink::SubmitStatus::Permanent(message) => {
                    return Err(std::io::Error::other(format!(
                        "kernel layout sync failed: {message}"
                    )));
                }
            },
            Err(e) => {
                let ready = netlink::query_state().is_ok_and(|state| state.zwc.layout_ready);
                if !ready {
                    eprintln!("fgp-sync: kernel layout unavailable: {e}");
                }
            }
        }
    }
    netlink::push_policy(pairs)?;
    match netlink::submit_names(names, netlink::push_names) {
        netlink::SubmitStatus::Ok | netlink::SubmitStatus::Unsupported => Ok(()),
        netlink::SubmitStatus::Retryable(message)
        | netlink::SubmitStatus::Permanent(message) => Err(std::io::Error::other(format!(
            "policy applied but name table sync failed: {message}"
        ))),
    }
}

fn run_once_direct() -> ExitCode {
    let roots = roots();
    let result = confirm_once(sync::resolve(&roots), CONFIRM, || sync::resolve(&roots));
    match result {
        Ok(resolved) => match submit(&resolved.pairs, &resolved.names) {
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
        },
        Err(ResolveError::Config(message) | ResolveError::Missing(message)) => {
            eprintln!("fgp-sync: {message}");
            match submit(&[], &[]) {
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

fn command_write(paths: &Paths, command: RequestCommand) -> ExitCode {
    // Hold the same lock as the daemon through resolution, marker changes
    // and both submissions. Check pause only after winning the lock.
    let _lock = match control::writer(paths) {
        Ok(control::Writer::Direct(file)) => file,
        Ok(control::Writer::Daemon(pid)) => {
            return match control::send_request(paths, pid, command) {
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
        Err(e) => {
            eprintln!(
                "fgp-sync: cannot acquire lock {}: {e}",
                paths.lock().display()
            );
            return ExitCode::FAILURE;
        }
    };
    match command {
        RequestCommand::Once if paths.is_paused() => {
            eprintln!("fgp-sync: management is paused (use --resume to resume)");
            ExitCode::FAILURE
        }
        RequestCommand::Once => run_once_direct(),
        RequestCommand::Resume => {
            if let Err(e) = paths.clear_paused() {
                eprintln!("fgp-sync: cannot clear paused state: {e}");
                return ExitCode::FAILURE;
            }
            eprintln!("fgp-sync: management resumed (daemon not running; applying once)");
            run_once_direct()
        }
        RequestCommand::Clear => {
            if let Err(e) = paths.set_paused() {
                eprintln!("fgp-sync: cannot persist paused state: {e}");
                return ExitCode::FAILURE;
            }
            match submit(&[], &[]) {
                Ok(()) => {
                    eprintln!(
                        "fgp-sync: policy cleared; management paused (use --resume to resume)"
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("fgp-sync: management paused, but clearing failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

/// Machine-readable Action data. Keep the live observations separate from
/// the last daemon event. This path never resolves apps or loads packages.
fn brief_status(paths: &Paths, kernel: Option<netlink::PolicyState>) -> String {
    use std::fmt::Write;

    let pid = control::daemon_pid(paths);
    let mut out = format!(
        "daemon_running={}\ndaemon_pid={}\npaused={}\nkernel_available={}\n",
        u8::from(pid.is_some()),
        pid.unwrap_or(0),
        u8::from(paths.is_paused()),
        u8::from(kernel.is_some())
    );
    if let Some(state) = kernel {
        writeln!(
            out,
            "kernel_generation={}\nkernel_pairs={}\nzwc_mode={}\nzwc_layout={}",
            state.generation,
            state.count,
            state.zwc.mode.as_str(),
            u8::from(state.zwc.layout_ready)
        )
        .unwrap();
        if state.version_code > 0 {
            writeln!(out, "kernel_version={}", state.version_code).unwrap();
        } else {
            out.push_str("kernel_version=unknown\n");
        }
        if state.abi.aware {
            writeln!(out, "kernel_armed={}", u8::from(state.abi.armed)).unwrap();
        }
    }
    let last = state::Status::read(paths);
    writeln!(
        out,
        "name_sync={}",
        last.as_ref()
            .map_or(NameSync::Ok, |status| status.name_sync)
            .as_str()
    )
    .unwrap();
    let Some(last) = last else {
        out.push_str("last_action=none\n");
        return out;
    };
    writeln!(
        out,
        "last_action={}\nlast_update_unix={}",
        last.action, last.updated
    )
    .unwrap();
    match last.action.as_str() {
        "applied" | "unchanged" if !last.config_path.is_empty() => {
            writeln!(out, "last_apps={}\nlast_pairs={}", last.apps, last.pairs).unwrap();
        }
        "cleared" | "latched" => {
            let reason = if last.config_missing {
                "missing"
            } else if last.config_path.is_empty() {
                "invalid"
            } else {
                "empty"
            };
            writeln!(out, "last_clear_reason={reason}").unwrap();
        }
        "error" => writeln!(out, "last_message={}", last.message).unwrap(),
        _ => {}
    }
    out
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
    let last = state::Status::read(paths);
    println!(
        "name_sync: {}",
        last.as_ref()
            .map_or(NameSync::Ok, |status| status.name_sync)
            .as_str()
    );
    match last {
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
        Err(ResolveError::Missing(message)) => println!("config_now: missing: {message}"),
        Err(ResolveError::Other(message)) => println!("config_now: unavailable: {message}"),
    }
    match netlink::query_state() {
        Ok(state) => {
            println!(
                "kernel_state: generation={} count={}",
                state.generation, state.count
            );
            println!(
                "zero_width: {} (layout {})",
                state.zwc.mode.as_str(),
                if state.zwc.layout_ready {
                    "ready"
                } else {
                    "missing"
                }
            );
            if state.version_code > 0 {
                println!("kernel_version: {}", state.version_code);
            } else {
                println!("kernel_version: unknown (legacy module)");
            }
        }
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
        Command::Clear => command_write(&paths, RequestCommand::Clear),
        Command::Resume => command_write(&paths, RequestCommand::Resume),
        Command::Status => {
            print_status(&paths);
            ExitCode::SUCCESS
        }
        Command::StatusBrief => {
            print!("{}", brief_status(&paths, netlink::query_state().ok()));
            ExitCode::SUCCESS
        }
        Command::Once => command_write(&paths, RequestCommand::Once),
        Command::Dump => match sync::resolve(&roots()) {
            Ok(resolved) => {
                print_dump(&resolved);
                ExitCode::SUCCESS
            }
            Err(
                ResolveError::Config(message)
                | ResolveError::Missing(message)
                | ResolveError::Other(message),
            ) => {
                eprintln!("fgp-sync: {message}");
                ExitCode::FAILURE
            }
        },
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
