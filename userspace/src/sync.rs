// SPDX-License-Identifier: GPL-2.0-only
use crate::config;
use crate::hma;
use crate::netlink::{NameEntry, NAME_FLAG_APP_DIR, NAME_FLAG_DATA_DIR};
use crate::packages::{self, PackageDb};
use crate::policy::{self, Pair};
use std::collections::BTreeSet;
use std::path::PathBuf;

pub struct Resolved {
    pub config_path: PathBuf,
    pub apps: usize,
    pub packages: usize,
    pub pairs: Vec<Pair>,
    pub names: Vec<NameEntry>,
}

fn build_names(pairs: &[Pair], db: &PackageDb) -> Vec<NameEntry> {
    // Callers are needed for isolated-process owner resolution; targets are
    // needed by the kernel to match Android/{data,obb,media}/<pkg> paths.
    let mut appids = BTreeSet::new();
    for pair in pairs {
        appids.insert(pair.caller);
        appids.insert(pair.target);
    }
    let mut names = Vec::new();
    let mut seen = BTreeSet::new();
    for package in db.entries() {
        if appids.contains(&package.appid)
            && seen.insert((package.appid, package.name.as_str()))
        {
            let mut flags = 0u16;
            if package.has_app_dir() {
                flags |= NAME_FLAG_APP_DIR;
            }
            if package.has_data_dir() {
                flags |= NAME_FLAG_DATA_DIR;
            }
            names.push(NameEntry {
                appid: package.appid,
                flags,
                name: package.name.clone(),
            });
        }
    }
    names
}

impl Resolved {
    pub fn is_empty_scope(&self) -> bool {
        self.apps == 0
    }
}

#[derive(Debug)]
pub enum ResolveError {
    /// Missing and invalid inputs have the same policy semantics but distinct UI states.
    Missing(String),
    Config(String),
    /// Transient failure (package database, policy size); keep the active table.
    Other(String),
}

pub fn resolve(roots: &[PathBuf]) -> Result<Resolved, ResolveError> {
    resolve_with_rules(roots, |rules| {
        let mut db = packages::load_base()?;
        if rules.needs_system_flags(&db) && !db.load_system_flags() {
            return Err("cannot load system package flags".to_string());
        }
        Ok(db)
    })
}

/// Resolve with an injected package source that does not need to know whether
/// system-package flags are used. Existing callers and tests use this entry.
pub fn resolve_with<F>(roots: &[PathBuf], load_packages: F) -> Result<Resolved, ResolveError>
where
    F: FnOnce() -> Result<PackageDb, String>,
{
    resolve_with_rules(roots, |_| load_packages())
}

/// Resolve with a package loader that receives the parsed rules, so it can
/// load the base package list first and only run
/// `cmd package list packages -s` when an installed whitelist entry needs the
/// system-package flag. When the configuration has no scoped apps the package
/// database is not consulted at all.
pub fn resolve_with_rules<F>(
    roots: &[PathBuf],
    load_packages: F,
) -> Result<Resolved, ResolveError>
where
    F: FnOnce(&hma::HmaRules) -> Result<PackageDb, String>,
{
    let found = config::find_config(roots)
        .ok_or_else(|| ResolveError::Missing("HMA-OSS config not found".to_string()))?;
    let rules = hma::load(&found.path, &found.dir).map_err(|e| {
        ResolveError::Config(format!("failed to parse {}: {e}", found.path.display()))
    })?;
    if rules.app_count() == 0 {
        return Ok(Resolved {
            config_path: found.path,
            apps: 0,
            packages: 0,
            pairs: Vec::new(),
            names: Vec::new(),
        });
    }
    let mut db = load_packages(&rules).map_err(ResolveError::Other)?;
    let pairs = policy::build(&rules, &db)
        .map_err(|e| ResolveError::Other(format!("policy too large: {e}")))?;
    if !pairs.is_empty() {
        // Best effort: without code paths the kernel falls back to the
        // system flag heuristic, so a failed query must not block the policy.
        let _ = db.load_app_dirs();
    }
    let names = build_names(&pairs, &db);
    Ok(Resolved {
        config_path: found.path,
        apps: rules.app_count(),
        packages: db.len(),
        pairs,
        names,
    })
}
