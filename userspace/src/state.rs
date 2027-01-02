// SPDX-License-Identifier: GPL-2.0-only
//! On-disk control and diagnostic state shared between the daemon and CLI.
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_MODULE_DIR: &str = "/data/adb/modules/fgetpriority-next";
/// Control requests older than this are considered abandoned and ignored.
pub const REQUEST_MAX_AGE_MS: u64 = 30_000;

const REQUEST_PREFIX: &str = "fgp-sync.request.";
const RESULT_PREFIX: &str = "fgp-sync.result.";

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Kernel boot id used to tell whether a leftover `.arm_attempt` marker came
/// from the current boot or from a boot that died while arming hooks.
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
pub fn boot_id() -> Option<String> {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
}

/// versionCode of the installed module package, used to compare against the
/// version baked into the running kernel module. 0 means unknown/unreadable.
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
pub fn module_version_code(paths: &Paths) -> u32 {
    let Ok(prop) = fs::read_to_string(paths.module_dir().join("module.prop")) else {
        return 0;
    };
    prop.lines().find_map(|line| {
        line.trim_end_matches('\r')
            .strip_prefix("versionCode=")
            .and_then(|value| value.trim().parse::<u32>().ok())
    })
    .unwrap_or(0)
}

#[derive(Clone, Debug)]
pub struct Paths {
    dir: PathBuf,
}

#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
impl Paths {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn default_module() -> Self {
        Self::new(DEFAULT_MODULE_DIR)
    }

    pub fn module_dir(&self) -> &Path {
        &self.dir
    }

    pub fn lock(&self) -> PathBuf {
        self.dir.join("fgp-sync.lock")
    }

    pub fn pid(&self) -> PathBuf {
        self.dir.join("fgp-sync.pid")
    }

    pub fn paused(&self) -> PathBuf {
        self.dir.join("fgp-sync.paused")
    }

    pub fn arm_attempt(&self) -> PathBuf {
        self.dir.join(".arm_attempt")
    }

    pub fn arm_attempt_boot(&self) -> Option<String> {
        fs::read_to_string(self.arm_attempt())
            .ok()
            .map(|text| text.trim().to_string())
            .filter(|text| !text.is_empty())
    }

    pub fn request_for(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{REQUEST_PREFIX}{id}"))
    }

    pub fn result_for(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{RESULT_PREFIX}{id}"))
    }

    fn files_with_prefix(&self, prefix: &str) -> Vec<PathBuf> {
        let mut files: Vec<PathBuf> = match fs::read_dir(&self.dir) {
            Ok(entries) => entries
                .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                .filter(|path| {
                    path.file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.starts_with(prefix))
                })
                .collect(),
            Err(_) => Vec::new(),
        };
        files.sort();
        files
    }

    pub fn pending_requests(&self) -> Vec<PathBuf> {
        self.files_with_prefix(REQUEST_PREFIX)
    }

    pub fn pending_results(&self) -> Vec<PathBuf> {
        self.files_with_prefix(RESULT_PREFIX)
    }

    pub fn status(&self) -> PathBuf {
        self.dir.join("fgp-sync.status")
    }

    pub fn is_paused(&self) -> bool {
        self.paused().exists()
    }

    pub fn set_paused(&self) -> io::Result<()> {
        write_atomic(&self.paused(), "1\n")
    }

    pub fn clear_paused(&self) -> io::Result<()> {
        match fs::remove_file(self.paused()) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

pub fn write_atomic(path: &Path, data: &str) -> io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "state".to_string());
    let tmp = parent.join(format!(".{name}.tmp.{}", std::process::id()));
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| -> io::Result<()> {
        let mut file = options.open(&tmp)?;
        file.write_all(data.as_bytes())?;
        drop(file);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestCommand {
    Clear,
    Resume,
    Once,
    Arm,
}

impl RequestCommand {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Clear => "clear",
            Self::Resume => "resume",
            Self::Once => "once",
            Self::Arm => "arm",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "clear" => Some(Self::Clear),
            "resume" => Some(Self::Resume),
            "once" => Some(Self::Once),
            "arm" => Some(Self::Arm),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub id: String,
    pub command: RequestCommand,
    pub submitted_ms: u64,
}

pub fn render_request(id: &str, command: RequestCommand, submitted_ms: u64) -> String {
    format!("{id}\n{}\n{submitted_ms}\n", command.as_str())
}

pub fn parse_request(text: &str) -> Option<Request> {
    let mut lines = text.lines();
    let id = lines.next()?.trim();
    let command = RequestCommand::parse(lines.next()?.trim())?;
    let submitted_ms: u64 = lines.next()?.trim().parse().ok()?;
    if id.is_empty() {
        return None;
    }
    Some(Request {
        id: id.to_string(),
        command,
        submitted_ms,
    })
}

pub fn request_is_fresh(request: &Request, now_ms: u64) -> bool {
    // Reject abandoned requests and timestamps from the future (clock change).
    now_ms.saturating_sub(request.submitted_ms) <= REQUEST_MAX_AGE_MS
        && request.submitted_ms <= now_ms.saturating_add(5_000)
}

pub fn parse_result(text: &str) -> Option<(String, bool, String)> {
    let mut lines = text.lines();
    let id = lines.next()?.trim().to_string();
    if id.is_empty() {
        return None;
    }
    let line = lines.next()?.trim();
    let (status, message) = match line.split_once(' ') {
        Some((status, message)) => (status, message),
        None => (line, ""),
    };
    let ok = match status {
        "ok" => true,
        "error" => false,
        _ => return None,
    };
    Some((id, ok, message.to_string()))
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NameSync {
    #[default]
    Ok,
    Degraded,
    Unsupported,
}

impl NameSync {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Degraded => "degraded",
            Self::Unsupported => "unsupported",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "ok" => Some(Self::Ok),
            "degraded" => Some(Self::Degraded),
            "unsupported" => Some(Self::Unsupported),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    pub pid: u32,
    pub paused: bool,
    pub updated: u64,
    pub action: String,
    pub message: String,
    pub config_path: String,
    pub config_missing: bool,
    pub apps: usize,
    pub pairs: usize,
    pub name_sync: NameSync,
}

fn clean_message(message: &str) -> String {
    message.replace(['\n', '\r'], " ")
}

impl Status {
    #[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
    pub fn stamp_now(&mut self) {
        self.updated = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
    }

    /// Whether every persisted field except the timestamp is identical.
    pub fn same_persistent(&self, other: &Self) -> bool {
        self.pid == other.pid
            && self.paused == other.paused
            && self.action == other.action
            && self.message == other.message
            && self.config_path == other.config_path
            && self.config_missing == other.config_missing
            && self.apps == other.apps
            && self.pairs == other.pairs
            && self.name_sync == other.name_sync
    }

    pub fn render(&self) -> String {
        format!(
            "pid={}\npaused={}\nupdated={}\naction={}\nmessage={}\nconfig_path={}\nconfig_missing={}\napps={}\npairs={}\nname_sync={}\n",
            self.pid,
            if self.paused { 1 } else { 0 },
            self.updated,
            clean_message(&self.action),
            clean_message(&self.message),
            clean_message(&self.config_path),
            u8::from(self.config_missing),
            self.apps,
            self.pairs,
            self.name_sync.as_str()
        )
    }

    pub fn parse(text: &str) -> Option<Self> {
        let mut status = Status::default();
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            match key {
                "pid" => status.pid = value.parse().ok()?,
                "paused" => status.paused = value == "1",
                "updated" => status.updated = value.parse().unwrap_or(0),
                "action" => status.action = value.to_string(),
                "message" => status.message = value.to_string(),
                "config_path" => status.config_path = value.to_string(),
                "config_missing" => status.config_missing = value == "1",
                "apps" => status.apps = value.parse().unwrap_or(0),
                "pairs" => status.pairs = value.parse().unwrap_or(0),
                "name_sync" => status.name_sync = NameSync::parse(value).unwrap_or_default(),
                _ => {}
            }
        }
        Some(status)
    }

    pub fn write(&self, paths: &Paths) -> io::Result<()> {
        write_atomic(&paths.status(), &self.render())
    }

    pub fn read(paths: &Paths) -> Option<Self> {
        let text = fs::read_to_string(paths.status()).ok()?;
        Self::parse(&text)
    }
}

pub fn write_result(paths: &Paths, id: &str, ok: bool, message: &str) -> io::Result<()> {
    let status = if ok { "ok" } else { "error" };
    write_atomic(
        &paths.result_for(id),
        &format!("{id}\n{status} {}\n", clean_message(message)),
    )
}
