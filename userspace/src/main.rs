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

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use sync::ResolveError;

const USAGE: &str = "usage: fgp-sync [--once] [--dump] [--daemon] | --clear\n\
  --clear   revoke all active rules without reading any configuration\n\
  --once    resolve config and upload policy once (default)\n\
  --dump    print resolved caller/target appId pairs\n\
  --daemon  keep watching HMA-OSS config and re-sync";

fn roots() -> Vec<PathBuf> {
    vec![PathBuf::from("/data/misc"), PathBuf::from("/data/system")]
}

fn run_once(dump: bool) -> ExitCode {
    match sync::resolve(&roots()) {
        Ok(resolved) => {
            if dump {
                println!("# config: {}", resolved.config_path.display());
                println!(
                    "# packages: {}, pairs: {}",
                    resolved.packages,
                    resolved.pairs.len()
                );
                for pair in &resolved.pairs {
                    println!("{} {}", pair.caller, pair.target);
                }
                return ExitCode::SUCCESS;
            }
            match netlink::push_policy(&resolved.pairs) {
                Ok(()) => {
                    eprintln!(
                        "fgp-sync: {} pair(s) from {} app config(s): applied",
                        resolved.pairs.len(),
                        resolved.apps
                    );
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
            if !dump {
                // Revoke any stale table instead of leaving old rules active.
                match netlink::push_policy(&[]) {
                    Ok(()) => eprintln!("fgp-sync: stale policy cleared"),
                    Err(e) => eprintln!("fgp-sync: clearing stale policy failed: {e}"),
                }
            }
            ExitCode::FAILURE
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
    if args.len() == 1 && args[0] == "--clear" {
        return clear();
    }
    let mut dump = false;
    let mut daemon = false;
    for arg in &args {
        match arg.as_str() {
            "--once" => {}
            "--dump" => dump = true,
            "--daemon" => daemon = true,
            "--help" | "-h" => {
                eprintln!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            _ => {
                eprintln!("fgp-sync: unknown argument: {arg}");
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    if daemon {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            return daemon::run(&roots());
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            eprintln!("fgp-sync: --daemon requires Linux or Android");
            return ExitCode::FAILURE;
        }
    }
    run_once(dump)
}

#[cfg(test)]
mod tests;
