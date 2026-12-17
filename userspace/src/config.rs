// SPDX-License-Identifier: GPL-2.0-only
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

pub const HMA_PREFIX: &str = "hide_my_applist_";
pub const CONFIG_NAME: &str = "config.json";
pub const CACHE_V2: &str = "preset_cache_v2.json";
pub const CACHE_OLD: &str = "preset_cache.json";
pub const PACKAGES_LIST: &str = "/data/system/packages.list";
pub const MAX_JSON_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoundConfig {
    pub path: PathBuf,
    pub dir: PathBuf,
}

#[derive(Debug)]
pub enum JsonError {
    Io(io::Error),
    Invalid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
pub struct FileStamp {
    len: u64,
    mtime_ns: u128,
}

#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
pub fn file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Some(FileStamp {
        len: meta.len(),
        mtime_ns,
    })
}

/// All existing `hide_my_applist_*` directories under the roots, whether or not
/// they currently contain a config.json. Watchers use this so a directory whose
/// config was deleted is still watched for the config being restored.
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
pub fn list_app_dirs(roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for root in roots {
        let Ok(entries) = fs::read_dir(root) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            if !name.as_encoded_bytes().starts_with(HMA_PREFIX.as_bytes()) {
                continue;
            }
            let dir = root.join(&name);
            if dir.is_dir() {
                dirs.push(dir);
            }
        }
    }
    dirs
}

/// Pick the most recently modified `hide_my_applist_*/config.json` across the
/// candidate roots, matching the original C discovery order.
pub fn find_config(roots: &[PathBuf]) -> Option<FoundConfig> {
    let mut best: Option<(u128, FoundConfig)> = None;
    for root in roots {
        let Ok(entries) = fs::read_dir(root) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            if !name.as_encoded_bytes().starts_with(HMA_PREFIX.as_bytes()) {
                continue;
            }
            let dir = root.join(&name);
            let path = dir.join(CONFIG_NAME);
            let Ok(meta) = fs::metadata(&path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            if best.as_ref().is_none_or(|(t, _)| mtime_ns > *t) {
                best = Some((mtime_ns, FoundConfig { path, dir }));
            }
        }
    }
    best.map(|(_, found)| found)
}

/// Read a bounded, regular JSON file and parse a single complete JSON value.
pub fn load_json(path: &Path) -> Result<Value, JsonError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = options.open(path).map_err(JsonError::Io)?;
    let meta = file.metadata().map_err(JsonError::Io)?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_JSON_BYTES {
        return Err(JsonError::Invalid);
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize + 1);
    file.take(MAX_JSON_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(JsonError::Io)?;
    if bytes.is_empty() || bytes.len() as u64 > MAX_JSON_BYTES {
        return Err(JsonError::Invalid);
    }
    serde_json::from_slice(&bytes).map_err(|_| JsonError::Invalid)
}
