// SPDX-License-Identifier: GPL-2.0-only
//! On-disk control and diagnostic state shared between the daemon and CLI.
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_MODULE_DIR: &str = "/data/adb/modules/fgetpriority";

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

    pub fn lock(&self) -> PathBuf {
        self.dir.join("fgp-sync.lock")
    }

    pub fn pid(&self) -> PathBuf {
        self.dir.join("fgp-sync.pid")
    }

    pub fn paused(&self) -> PathBuf {
        self.dir.join("fgp-sync.paused")
    }

    pub fn request(&self) -> PathBuf {
        self.dir.join("fgp-sync.request")
    }

    pub fn result(&self) -> PathBuf {
        self.dir.join("fgp-sync.result")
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
}

impl RequestCommand {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Clear => "clear",
            Self::Resume => "resume",
            Self::Once => "once",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "clear" => Some(Self::Clear),
            "resume" => Some(Self::Resume),
            "once" => Some(Self::Once),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub id: String,
    pub command: RequestCommand,
}

pub fn parse_request(text: &str) -> Option<Request> {
    let mut lines = text.lines();
    let id = lines.next()?.trim();
    let command = RequestCommand::parse(lines.next()?.trim())?;
    if id.is_empty() {
        return None;
    }
    Some(Request {
        id: id.to_string(),
        command,
    })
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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    pub pid: u32,
    pub paused: bool,
    pub updated: u64,
    pub action: String,
    pub message: String,
    pub config_path: String,
    pub apps: usize,
    pub pairs: usize,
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

    pub fn render(&self) -> String {
        format!(
            "pid={}\npaused={}\nupdated={}\naction={}\nmessage={}\nconfig_path={}\napps={}\npairs={}\n",
            self.pid,
            if self.paused { 1 } else { 0 },
            self.updated,
            clean_message(&self.action),
            clean_message(&self.message),
            clean_message(&self.config_path),
            self.apps,
            self.pairs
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
                "apps" => status.apps = value.parse().unwrap_or(0),
                "pairs" => status.pairs = value.parse().unwrap_or(0),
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
        &paths.result(),
        &format!("{id}\n{status} {}\n", clean_message(message)),
    )
}
