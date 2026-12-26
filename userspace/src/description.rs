// SPDX-License-Identifier: GPL-2.0-only
//! Project a completed daemon observation onto the module card. No polling,
//! config parsing, or transport queries belong here.
use crate::netlink::PolicyState;
use crate::state::Status;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sync {
    Ready { apps: usize, pairs: usize },
    Empty,
    Missing,
    Invalid,
    Paused,
    ClearFailed,
    Error,
    Mismatch,
    Stopped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Card {
    verified: bool,
    sync: Sync,
}

impl Card {
    pub fn snapshot(status: &Status, paused_cleared: bool, observed: Option<PolicyState>) -> Self {
        let expected = if status.paused { 0 } else { status.pairs };
        let sync = if status.paused && !paused_cleared {
            Sync::ClearFailed
        } else if status.action == "error" {
            Sync::Error
        } else if observed.is_some_and(|state| state.count as usize != expected) {
            Sync::Mismatch
        } else if status.paused {
            Sync::Paused
        } else if status.config_missing {
            Sync::Missing
        } else if status.config_path.is_empty() {
            Sync::Invalid
        } else if status.apps == 0 {
            Sync::Empty
        } else {
            Sync::Ready {
                apps: status.apps,
                pairs: status.pairs,
            }
        };
        Self {
            verified: observed.is_some(),
            sync,
        }
    }

    pub fn stopped() -> Self {
        Self {
            verified: false,
            sync: Sync::Stopped,
        }
    }

    fn render(self, zh: bool, multiline: bool) -> String {
        let kernel = if self.verified { "✅" } else { "⚠️" };
        let (icon, cn, en) = match self.sync {
            Sync::Ready { apps, pairs } => {
                // Keep counts together on narrow cards. A module.prop value
                // must stay on a single physical line.
                let sep = if multiline { "\n" } else { " | " };
                return if zh {
                    let summary = if self.verified {
                        "✅内核 · ✅同步"
                    } else {
                        "⚠️内核未核验 · ✅已提交"
                    };
                    format!("[{summary}] HMA-OSS{sep}{apps} 个应用 · {pairs} 对规则")
                } else {
                    let summary = if self.verified {
                        "✅Kernel · ✅Sync"
                    } else {
                        "⚠️Unverified · ✅Submitted"
                    };
                    let a = if apps == 1 { "app" } else { "apps" };
                    let p = if pairs == 1 { "pair" } else { "pairs" };
                    format!("[{summary}] HMA-OSS{sep}{apps} {a} · {pairs} {p}")
                };
            }
            Sync::Empty => ("⏳", "HMA-OSS 未配置作用域", "No apps in HMA-OSS scope"),
            Sync::Missing => ("⏳", "等待 HMA-OSS 配置", "Waiting for HMA-OSS config"),
            Sync::Invalid => (
                "⚠️",
                "HMA-OSS 配置异常，已清空规则",
                "Invalid HMA-OSS config, rules cleared",
            ),
            Sync::Paused => ("⏸️", "已暂停，已清空规则", "Paused, rules cleared"),
            Sync::ClearFailed => (
                "⏸️",
                "已暂停，清空规则失败",
                "Paused, failed to clear rules",
            ),
            Sync::Error => ("❌", "同步异常，点“执行”查看详情", "Sync error, see Action"),
            Sync::Mismatch => ("⚠️", "内核规则数不匹配", "Kernel rule count mismatch"),
            Sync::Stopped => ("❌", "同步服务已停止", "Sync service stopped"),
        };
        if zh {
            format!("[{kernel}内核 · {icon}同步] {cn}")
        } else {
            format!("[{kernel}Kernel · {icon}Sync] {en}")
        }
    }
}

/// A failed display update may retry at a later daemon event. No new timer.
#[derive(Default)]
struct Cache {
    last: Option<Card>,
    retry_after: Option<Instant>,
}

impl Cache {
    fn update(&mut self, card: Card, publish: impl FnOnce() -> bool) {
        if self.last == Some(card) && self.retry_after.is_none_or(|t| Instant::now() < t) {
            return;
        }
        self.last = Some(card);
        self.retry_after = (!publish()).then(|| Instant::now() + Duration::from_secs(300));
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Backend {
    Prop,
    Native(String),
}

impl Backend {
    // The service probes one executable. Never search PATH again in the
    // long-lived process or take an unrelated executable from its environment.
    fn selected(mode: &str, executable: String) -> Option<Self> {
        let name = match mode {
            "prop" => return Some(Self::Prop),
            "ksu" => "ksud",
            "apatch" => "apd",
            _ => return None,
        };
        let (dir, file) = executable.rsplit_once('/')?;
        let trusted = matches!(
            dir,
            "/data/adb"
                | "/data/adb/ksu/bin"
                | "/data/adb/ksun/bin"
                | "/data/adb/ap/bin"
                | "/data/adb/apatch/bin"
                | "/system/bin"
                | "/system/xbin"
                | "/system_ext/bin"
                | "/vendor/bin"
                | "/product/bin"
        );
        (file == name && trusted).then_some(Self::Native(executable))
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub struct Publisher<'a> {
    dir: &'a std::path::Path,
    backend: Option<Backend>,
    zh: bool,
    cache: Cache,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl<'a> Publisher<'a> {
    pub fn new(paths: &'a crate::state::Paths) -> Self {
        Self {
            dir: paths.module_dir(),
            backend: Backend::selected(
                &std::env::var("FGP_DISPLAY").unwrap_or_default(),
                std::env::var("FGP_MANAGER_BIN").unwrap_or_default(),
            ),
            zh: std::env::var("FGP_LANG").as_deref() == Ok("zh"),
            cache: Cache::default(),
        }
    }

    pub fn update(&mut self, card: Card) {
        use std::process::Command;
        let Some(backend) = &self.backend else {
            return;
        };
        self.cache.update(card, || {
            let inactive = self.dir.join("disable").exists() || self.dir.join("remove").exists();
            let mut command = match backend {
                Backend::Prop => {
                    let mut cmd = Command::new("/system/bin/sh");
                    cmd.arg(self.dir.join("status.sh"));
                    if inactive {
                        cmd.arg("--restore");
                    } else {
                        cmd.arg(card.render(self.zh, false));
                    }
                    cmd
                }
                Backend::Native(bin) => {
                    if inactive {
                        return true;
                    }
                    let mut cmd = Command::new(bin);
                    cmd.args(["module", "config", "set", "--temp", "override.description"]);
                    cmd.arg(card.render(self.zh, true));
                    cmd
                }
            };
            crate::packages::capture(&mut command, Duration::from_secs(2)).is_some()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observed(count: u32) -> Option<PolicyState> {
        Some(PolicyState {
            generation: 7,
            count,
        })
    }

    fn active() -> Status {
        Status {
            action: "applied".into(),
            config_path: "config.json".into(),
            apps: 6,
            pairs: 187,
            ..Status::default()
        }
    }

    #[test]
    fn card_distinguishes_confirmed_unverified_and_mismatched_counts() {
        let mut status = active();
        let card = Card::snapshot(&status, true, observed(187));
        assert_eq!(
            card.render(true, false),
            "[✅内核 · ✅同步] HMA-OSS | 6 个应用 · 187 对规则"
        );
        assert_eq!(
            card.render(false, false),
            "[✅Kernel · ✅Sync] HMA-OSS | 6 apps · 187 pairs"
        );
        assert_eq!(
            card.render(true, true),
            "[✅内核 · ✅同步] HMA-OSS\n6 个应用 · 187 对规则"
        );
        let unknown = Card::snapshot(&status, true, None);
        assert!(unknown.render(true, true).starts_with("[⚠️内核未核验"));
        let drift = Card::snapshot(&status, true, observed(1));
        assert_eq!(drift.sync, Sync::Mismatch);
        assert!(!drift.render(false, false).contains("187"));
        status.pairs = 0;
        let zero = Card::snapshot(&status, true, observed(0));
        assert!(zero.render(false, true).contains("6 apps · 0 pairs"));
        status.apps = 0;
        assert_eq!(Card::snapshot(&status, true, observed(0)).sync, Sync::Empty);
        status.config_path.clear();
        status.config_missing = true;
        assert_eq!(
            Card::snapshot(&status, true, observed(0)).sync,
            Sync::Missing
        );
        status.config_missing = false;
        assert_eq!(
            Card::snapshot(&status, true, observed(0)).sync,
            Sync::Invalid
        );
    }

    #[test]
    fn only_pass_probed_manager_paths_to_the_daemon() {
        for (kind, path) in [
            ("ksu", "/data/adb/ksu/bin/ksud"),
            ("ksu", "/system/bin/ksud"),
            ("apatch", "/data/adb/apd"),
        ] {
            assert_eq!(
                Backend::selected(kind, path.into()),
                Some(Backend::Native(path.into()))
            );
        }
        for path in [
            "",
            "ksud",
            "/data/local/tmp/ksud",
            "/system/bin/../ksud",
            "/data/adb/apd",
        ] {
            assert!(Backend::selected("ksu", path.into()).is_none());
        }
        assert_eq!(
            Backend::selected("prop", String::new()),
            Some(Backend::Prop)
        );
    }

    #[test]
    fn errors_and_pause_do_not_advertise_stale_counts_or_diagnostics() {
        let mut status = active();
        status.action = "error".into();
        status.message = "private diagnostic\nsecond line".into();
        let error = Card::snapshot(&status, true, None);
        assert_eq!(error.sync, Sync::Error);
        status.paused = true;
        let failed = Card::snapshot(&status, false, None);
        assert_eq!(failed.sync, Sync::ClearFailed);
        status.action = "paused".into();
        let paused = Card::snapshot(&status, true, observed(0));
        assert_eq!(paused.sync, Sync::Paused);
        for card in [error, failed, paused, Card::stopped()] {
            for lang in [true, false] {
                let text = card.render(lang, false);
                assert!(!text.contains("187") && !text.contains("private"));
                assert_eq!(text.lines().count(), 1);
            }
        }
    }

    #[test]
    fn unchanged_cards_never_publish_and_failed_writes_back_off() {
        let mut cache = Cache::default();
        let mut status = active();
        let ready = Card::snapshot(&status, true, observed(187));
        cache.update(ready, || true);
        status.action = "unchanged".into();
        for generation in 1..1000 {
            let state = PolicyState {
                generation,
                count: 187,
            };
            let card = Card::snapshot(&status, true, Some(state));
            cache.update(card, || panic!("idle update"));
        }
        let stopped = Card::stopped();
        cache.update(stopped, || false);
        assert!(cache.retry_after.is_some());
        cache.update(stopped, || panic!("immediate retry"));
        cache.retry_after = Some(Instant::now());
        cache.update(stopped, || true);
        assert!(cache.retry_after.is_none());
        cache.update(ready, || true);
        assert_eq!(cache.last, Some(ready));
    }
}
