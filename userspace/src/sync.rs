// SPDX-License-Identifier: GPL-2.0-only
use crate::config;
use crate::hma;
use crate::packages;
use crate::policy::{self, Pair};
use std::path::PathBuf;

pub struct Resolved {
    pub config_path: PathBuf,
    pub apps: usize,
    pub packages: usize,
    pub pairs: Vec<Pair>,
}

pub enum ResolveError {
    /// Configuration missing/unreadable/malformed: the stale policy must be cleared.
    Config(String),
    /// Transient failure; retry without touching the active table.
    Other(String),
}

pub fn resolve(roots: &[PathBuf]) -> Result<Resolved, ResolveError> {
    let found = config::find_config(roots)
        .ok_or_else(|| ResolveError::Config("HMA-OSS config not found".to_string()))?;
    let rules = hma::load(&found.path, &found.dir).map_err(|e| {
        ResolveError::Config(format!("failed to parse {}: {e}", found.path.display()))
    })?;
    let db = packages::load()
        .ok_or_else(|| ResolveError::Other("cannot load package list".to_string()))?;
    let pairs = policy::build(&rules, &db);
    Ok(Resolved {
        config_path: found.path,
        apps: rules.app_count(),
        packages: db.len(),
        pairs,
    })
}
