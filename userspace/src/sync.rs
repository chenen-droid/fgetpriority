// SPDX-License-Identifier: GPL-2.0-only
use crate::config;
use crate::hma;
use crate::packages::{self, PackageDb};
use crate::policy::{self, Pair};
use std::path::PathBuf;

pub struct Resolved {
    pub config_path: PathBuf,
    pub apps: usize,
    pub packages: usize,
    pub pairs: Vec<Pair>,
}

impl Resolved {
    pub fn is_empty_scope(&self) -> bool {
        self.apps == 0
    }
}

#[derive(Debug)]
pub enum ResolveError {
    /// Configuration missing/unreadable/malformed: the stale policy must be cleared.
    Config(String),
    /// Transient failure (package database, policy size); keep the active table.
    Other(String),
}

pub fn resolve(roots: &[PathBuf]) -> Result<Resolved, ResolveError> {
    resolve_with(roots, packages::load)
}

/// Resolve with an injected package source. When the configuration has no
/// scoped apps the package database is not consulted at all, so clearing an
/// explicitly empty configuration never depends on PackageManager.
pub fn resolve_with<F>(roots: &[PathBuf], load_packages: F) -> Result<Resolved, ResolveError>
where
    F: FnOnce() -> Result<PackageDb, String>,
{
    let found = config::find_config(roots)
        .ok_or_else(|| ResolveError::Config("HMA-OSS config not found".to_string()))?;
    let rules = hma::load(&found.path, &found.dir).map_err(|e| {
        ResolveError::Config(format!("failed to parse {}: {e}", found.path.display()))
    })?;
    if rules.app_count() == 0 {
        return Ok(Resolved {
            config_path: found.path,
            apps: 0,
            packages: 0,
            pairs: Vec::new(),
        });
    }
    let db = load_packages().map_err(ResolveError::Other)?;
    let pairs = policy::build(&rules, &db)
        .map_err(|e| ResolveError::Other(format!("policy too large: {e}")))?;
    Ok(Resolved {
        config_path: found.path,
        apps: rules.app_count(),
        packages: db.len(),
        pairs,
    })
}
