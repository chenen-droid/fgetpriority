// SPDX-License-Identifier: GPL-2.0-only
mod config;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod daemon;
mod guard;
mod hma;
mod netlink;
mod packages;
mod policy;
mod presets;
mod sync;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod watch;

use guard::CONFIRM;
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;
use sync::{ResolveError, Resolved};

const USAGE: &str = "usage: fgp-sync [--once | --dump | --daemon | --clear]\n\
  --clear   one-shot clear of the active table; a running daemon may re-apply its policy\n\
  --once    resolve config and upload policy once (default); invalid/empty config clears stale rules\n\
  --dump    read-only; print resolved caller/target appId pairs\n\
  --daemon  keep watching HMA-OSS config and re-sync";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    Once,
    Dump,
    Daemon,
    Clear,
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

fn run_once(dump: bool) -> ExitCode {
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
        Ok(resolved) => match netlink::push_policy(&resolved.pairs) {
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
        Err(ResolveError::Config(message)) => {
            eprintln!("fgp-sync: {message}");
            // Revoke any stale table instead of leaving old rules active.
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

fn clear() -> ExitCode {
    match netlink::push_policy(&[]) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("fgp-sync: {e}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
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
    match command {
        Command::Clear => clear(),
        Command::Once => run_once(false),
        Command::Dump => run_once(true),
        Command::Daemon => {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                daemon::run(&roots())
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
