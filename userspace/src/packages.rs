// SPDX-License-Identifier: GPL-2.0-only
use crate::config::PACKAGES_LIST;
use std::collections::HashMap;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const CMD_TIMEOUT: Duration = Duration::from_secs(5);
const CMD_POLL: Duration = Duration::from_millis(20);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Package {
    pub name: String,
    pub appid: u32,
    pub system: bool,
}

#[derive(Default)]
pub struct PackageDb {
    entries: Vec<Package>,
    index: HashMap<String, usize>,
}

impl PackageDb {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> &[Package] {
        &self.entries
    }

    pub fn find(&self, name: &str) -> Option<&Package> {
        self.index.get(name).map(|&i| &self.entries[i])
    }

    pub fn add(&mut self, name: &str, appid: u32) {
        if let Some(&i) = self.index.get(name) {
            if self.entries[i].appid == 0 {
                self.entries[i].appid = appid;
            }
            return;
        }
        let i = self.entries.len();
        self.entries.push(Package {
            name: name.to_string(),
            appid,
            system: false,
        });
        self.index.insert(name.to_string(), i);
    }

    pub fn parse_packages_list(&mut self, bytes: &[u8]) -> bool {
        for line in bytes.split(|&b| b == b'\n') {
            let line = String::from_utf8_lossy(line);
            let mut fields = line.split_whitespace();
            let (Some(name), Some(uid)) = (fields.next(), fields.next()) else {
                continue;
            };
            let Ok(uid) = uid.parse::<i64>() else {
                continue;
            };
            if uid < 0 || name.starts_with('#') || name == "shared_user" {
                continue;
            }
            self.add(name, (uid % 100000) as u32);
        }
        !self.entries.is_empty()
    }

    pub fn parse_cmd_uids(&mut self, bytes: &[u8]) {
        for raw in bytes.split(|&b| b == b'\n') {
            let line = String::from_utf8_lossy(raw);
            let line = line.trim_end_matches('\r');
            let Some(rest) = line.strip_prefix("package:") else {
                continue;
            };
            let Some((name, uid_part)) = rest.split_once(" uid:") else {
                continue;
            };
            let uid = uid_part
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            self.add(name, (uid % 100000) as u32);
        }
    }

    pub fn parse_system_flags(&mut self, bytes: &[u8]) {
        for raw in bytes.split(|&b| b == b'\n') {
            let line = String::from_utf8_lossy(raw);
            let line = line.trim_end_matches('\r');
            let Some(name) = line.strip_prefix("package:") else {
                continue;
            };
            if let Some(&i) = self.index.get(name) {
                self.entries[i].system = true;
            }
        }
    }

    pub fn load_packages_file(&mut self, path: &Path) -> bool {
        let Ok(bytes) = std::fs::read(path) else {
            return false;
        };
        self.parse_packages_list(&bytes)
    }

    pub fn load_packages_cmd(&mut self) -> bool {
        match run_capture(&["package", "list", "packages", "-U"]) {
            Some(out) => {
                self.parse_cmd_uids(&out);
                true
            }
            None => false,
        }
    }

    pub fn load_system_flags(&mut self) -> bool {
        match run_capture(&["package", "list", "packages", "-s"]) {
            Some(out) if !out.is_empty() => {
                self.parse_system_flags(&out);
                true
            }
            _ => false,
        }
    }
}

fn run_capture(args: &[&str]) -> Option<Vec<u8>> {
    let mut child = Command::new("/system/bin/cmd")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        let result = stdout.read_to_end(&mut buf).map(|_| buf).ok();
        let _ = tx.send(result);
    });
    let deadline = Instant::now() + CMD_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                thread::sleep(CMD_POLL);
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    let output = rx.recv_timeout(Duration::from_millis(500)).ok()??;
    if !status.success() {
        return None;
    }
    Some(output)
}

/// Load packages from packages.list, falling back to `cmd package list -U`,
/// then mark system packages. Any failed query is an error so callers do not
/// apply a policy computed from incomplete package metadata.
pub fn load() -> Result<PackageDb, String> {
    let mut db = PackageDb::new();
    if !db.load_packages_file(Path::new(PACKAGES_LIST)) {
        let _ = db.load_packages_cmd();
    }
    if db.is_empty() {
        return Err("cannot load package list".to_string());
    }
    if !db.load_system_flags() {
        return Err("cannot load system package flags".to_string());
    }
    Ok(db)
}
