// SPDX-License-Identifier: GPL-2.0-only
use crate::config;
use crate::hma;
use crate::netlink::{self, NameEntry, NAME_FLAG_APP_DIR, NAME_FLAG_DATA_DIR};
use crate::packages::{self, PackageDb};
use crate::policy::{self, Pair};
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::rc::Rc;

pub type SharedPackages = Rc<RefCell<PackageDb>>;

pub struct Resolved {
    pub config_path: PathBuf,
    pub apps: usize,
    pub packages: usize,
    pub pairs: Vec<Pair>,
    pub names: Vec<NameEntry>,
}

fn package_name_error(name: &str, appid: u32) -> Option<&'static str> {
    if !(netlink::APP_UID_MIN..=netlink::APP_UID_MAX).contains(&appid) {
        return Some("appid out of range");
    }
    let len = name.len();
    if len == 0 {
        return Some("empty name");
    }
    if len > netlink::MAX_NAME_LEN {
        return Some("name too long");
    }
    if !name
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
    {
        return Some("invalid character");
    }
    None
}

fn name_prefix(name: &str) -> String {
    let mut chars = name.chars();
    let mut out: String = chars.by_ref().take(32).flat_map(char::escape_default).collect();
    if chars.next().is_some() {
        out.push_str("...");
    }
    out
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
    let mut skipped = 0usize;
    for package in db.entries() {
        if !appids.contains(&package.appid)
            || !seen.insert((package.appid, package.name.as_str()))
        {
            continue;
        }
        if let Some(reason) = package_name_error(&package.name, package.appid) {
            skipped += 1;
            eprintln!(
                "fgp-sync: skipping invalid package name '{}' (appid {}): {reason}",
                name_prefix(&package.name),
                package.appid
            );
            continue;
        }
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
    if skipped > 0 {
        eprintln!("fgp-sync: skipped {skipped} invalid package name(s) from name table");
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
            db.invalidate_system_flags();
            return Err("cannot load system package flags".to_string());
        }
        Ok(Rc::new(RefCell::new(db)))
    })
}

/// Resolve with an injected package source that does not need to know whether
/// system-package flags are used. Existing callers and tests use this entry.
pub fn resolve_with<F>(roots: &[PathBuf], load_packages: F) -> Result<Resolved, ResolveError>
where
    F: FnOnce() -> Result<PackageDb, String>,
{
    resolve_with_rules(roots, |_| {
        Ok(Rc::new(RefCell::new(load_packages()?)))
    })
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
    F: FnOnce(&hma::HmaRules) -> Result<SharedPackages, String>,
{
    resolve_with_rules_using(roots, load_packages, |db| db.load_app_dirs())
}

/// Same as `resolve_with_rules`, with an injectable app_dir loader. The cache
/// is mutated in place so a shared package database keeps the loaded flags.
pub fn resolve_with_rules_using<F, A>(
    roots: &[PathBuf],
    load_packages: F,
    load_app_dirs: A,
) -> Result<Resolved, ResolveError>
where
    F: FnOnce(&hma::HmaRules) -> Result<SharedPackages, String>,
    A: FnOnce(&mut PackageDb) -> bool,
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
    let db = load_packages(&rules).map_err(ResolveError::Other)?;
    let (pairs, packages) = {
        let guard = db.borrow();
        let pairs = policy::build(&rules, &guard)
            .map_err(|e| ResolveError::Other(format!("policy too large: {e}")))?;
        (pairs, guard.len())
    };
    if !pairs.is_empty() {
        let mut guard = db.borrow_mut();
        if !guard.has_app_dirs() {
            // Best effort: without code paths the kernel does not count
            // unknown app_dir entries in the directory metadata adjustment.
            let _ = load_app_dirs(&mut guard);
        }
    }
    let names = {
        let guard = db.borrow();
        build_names(&pairs, &guard)
    };
    Ok(Resolved {
        config_path: found.path,
        apps: rules.app_count(),
        packages,
        pairs,
        names,
    })
}
