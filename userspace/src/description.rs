// SPDX-License-Identifier: GPL-2.0-only
//! Project a completed daemon observation onto the module card. No polling,
//! config parsing, or transport queries belong here.
use crate::netlink::{PolicyState, ZwcMode, ZwcState};
use crate::state::{NameSync, Status};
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
enum KernelMark {
    Unverified,
    Good,
    Legacy,
    Mismatch,
    Inactive,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Card {
    kernel: KernelMark,
    sync: Sync,
    zwc: ZwcState,
    names_degraded: bool,
}

impl Card {
    pub fn snapshot(status: &Status, paused_cleared: bool, observed: Option<PolicyState>) -> Self {
        Self::snapshot_with_version(status, paused_cleared, observed, 0)
    }

    pub fn snapshot_with_version(
        status: &Status,
        paused_cleared: bool,
        observed: Option<PolicyState>,
        expected_version: u32,
    ) -> Self {
        Self::snapshot_with_name_sync(
            status,
            paused_cleared,
            observed,
            expected_version,
            NameSync::Ok,
        )
    }

    pub fn snapshot_with_name_sync(
        status: &Status,
        paused_cleared: bool,
        observed: Option<PolicyState>,
        expected_version: u32,
        name_sync: NameSync,
    ) -> Self {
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
        let kernel = match observed {
            None => KernelMark::Unverified,
            Some(state) => {
                if state.abi.aware && !state.abi.armed {
                    KernelMark::Inactive
                } else if state.state_version < 2 || state.version_code == 0 {
                    KernelMark::Legacy
                } else if expected_version != 0 && state.version_code != expected_version {
                    KernelMark::Mismatch
                } else {
                    KernelMark::Good
                }
            }
        };
        Self {
            kernel,
            sync,
            zwc: observed.map(|state| state.zwc).unwrap_or_default(),
            names_degraded: name_sync == NameSync::Degraded,
        }
    }

    pub fn stopped() -> Self {
        Self {
            kernel: KernelMark::Unverified,
            sync: Sync::Stopped,
            zwc: ZwcState::default(),
            names_degraded: false,
        }
    }

    fn kernel_label(self, zh: bool) -> &'static str {
        match self.kernel {
            KernelMark::Good if zh => "✅内核",
            KernelMark::Good => "✅Kernel",
            KernelMark::Legacy if zh => "⚠️内核旧版",
            KernelMark::Legacy => "⚠️Kernel old",
            KernelMark::Mismatch if zh => "⚠️内核版本不符",
            KernelMark::Mismatch => "⚠️Kernel version mismatch",
            KernelMark::Inactive if zh => "⚠️内核未启用",
            KernelMark::Inactive => "⚠️Kernel inactive",
            KernelMark::Unverified if zh => "⚠️内核",
            KernelMark::Unverified => "⚠️Kernel",
        }
    }

    fn zwc_badge(self, zh: bool) -> Option<&'static str> {
        let (zh_badge, en_badge) = match self.zwc.mode {
            ZwcMode::Unknown => return None,
            ZwcMode::Raw if self.zwc.layout_ready => ("✅零宽", "✅Zero-width"),
            ZwcMode::Raw | ZwcMode::Kprobe => ("⚠️零宽", "⚠️Zero-width"),
            ZwcMode::Off => ("❌零宽", "❌Zero-width"),
        };
        Some(if zh { zh_badge } else { en_badge })
    }

    fn render(self, zh: bool, multiline: bool) -> String {
        let zwc = self.zwc_badge(zh);
        let (icon, cn, en) = match self.sync {
            Sync::Ready { apps, pairs } => {
                // Keep counts together on narrow cards. A module.prop value
                // must stay on a single physical line.
                let sep = if multiline { "\n" } else { " | " };
                return if zh {
                    let mut summary = if self.kernel == KernelMark::Unverified {
                        if self.names_degraded {
                            "⚠️内核未核验 · ⚠️同步(路径表异常)".to_string()
                        } else {
                            "⚠️内核未核验 · ✅已提交".to_string()
                        }
                    } else if self.names_degraded {
                        format!("{} · ⚠️同步(路径表异常)", self.kernel_label(zh))
                    } else {
                        format!("{} · ✅同步", self.kernel_label(zh))
                    };
                    if let Some(badge) = zwc {
                        summary.push_str(" · ");
                        summary.push_str(badge);
                    }
                    format!("[{summary}] HMA-OSS{sep}{apps} 个应用 · {pairs} 对规则")
                } else {
                    let mut summary = if self.kernel == KernelMark::Unverified {
                        if self.names_degraded {
                            "⚠️Unverified · ⚠️Sync(path table error)".to_string()
                        } else {
                            "⚠️Unverified · ✅Submitted".to_string()
                        }
                    } else if self.names_degraded {
                        format!("{} · ⚠️Sync(path table error)", self.kernel_label(zh))
                    } else {
                        format!("{} · ✅Sync", self.kernel_label(zh))
                    };
                    if let Some(badge) = zwc {
                        summary.push_str(" · ");
                        summary.push_str(badge);
                    }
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
        let summary = if zh {
            format!("{} · {icon}同步", self.kernel_label(zh))
        } else {
            format!("{} · {icon}Sync", self.kernel_label(zh))
        };
        let summary = match zwc {
            Some(badge) => format!("{summary} · {badge}"),
            None => summary,
        };
        if zh {
            format!("[{summary}] {cn}")
        } else {
            format!("[{summary}] {en}")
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
                        cmd.arg("--restore-prop");
                    } else {
                        cmd.arg("--write-prop");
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
            zwc: Default::default(),
            abi: Default::default(),
            version_code: 20,
            state_version: 2,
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
    fn unarmed_aware_kernel_shows_inactive_badge() {
        let status = active();
        let mut state = observed(187).unwrap();
        state.abi = crate::netlink::AbiState {
            aware: true,
            required: true,
            ready: false,
            armed: false,
        };
        let card = Card::snapshot_with_version(&status, true, Some(state), 20);
        assert_eq!(
            card.render(true, false),
            "[⚠️内核未启用 · ✅同步] HMA-OSS | 6 个应用 · 187 对规则"
        );
        assert_eq!(
            card.render(false, false),
            "[⚠️Kernel inactive · ✅Sync] HMA-OSS | 6 apps · 187 pairs"
        );
    }

    #[test]
    fn card_shows_zero_width_guard_state() {
        let status = active();
        let state = |mode, layout_ready| {
            Some(PolicyState {
                generation: 7,
                count: 187,
                zwc: ZwcState { mode, layout_ready },
                abi: Default::default(),
                version_code: 20,
                state_version: 2,
            })
        };
        let raw = Card::snapshot(&status, true, state(ZwcMode::Raw, true));
        assert_eq!(
            raw.render(true, false),
            "[✅内核 · ✅同步 · ✅零宽] HMA-OSS | 6 个应用 · 187 对规则"
        );
        assert_eq!(
            raw.render(false, false),
            "[✅Kernel · ✅Sync · ✅Zero-width] HMA-OSS | 6 apps · 187 pairs"
        );
        assert_eq!(
            raw.render(true, true),
            "[✅内核 · ✅同步 · ✅零宽] HMA-OSS\n6 个应用 · 187 对规则"
        );
        for (mode, layout_ready) in [
            (ZwcMode::Raw, false),
            (ZwcMode::Kprobe, true),
            (ZwcMode::Kprobe, false),
        ] {
            let card = Card::snapshot(&status, true, state(mode, layout_ready));
            assert!(card
                .render(true, false)
                .contains("[✅内核 · ✅同步 · ⚠️零宽]"));
            assert!(card
                .render(false, false)
                .contains("[✅Kernel · ✅Sync · ⚠️Zero-width]"));
        }
        let off = Card::snapshot(&status, true, state(ZwcMode::Off, false));
        assert!(off
            .render(true, false)
            .contains("[✅内核 · ✅同步 · ❌零宽]"));
        let unknown = Card::snapshot(&status, true, state(ZwcMode::Unknown, false));
        assert!(!unknown.render(true, false).contains("零宽"));
    }

    #[test]
    fn card_warns_about_legacy_or_mismatched_kernel_versions() {
        let status = active();
        let good = Card::snapshot_with_version(&status, true, observed(187), 20);
        assert_eq!(
            good.render(true, false),
            "[✅内核 · ✅同步] HMA-OSS | 6 个应用 · 187 对规则"
        );
        let legacy = PolicyState {
            generation: 7,
            count: 187,
            zwc: Default::default(),
            abi: Default::default(),
            version_code: 0,
            state_version: 0,
        };
        let card = Card::snapshot_with_version(&status, true, Some(legacy), 20);
        assert_eq!(
            card.render(true, false),
            "[⚠️内核旧版 · ✅同步] HMA-OSS | 6 个应用 · 187 对规则"
        );
        assert_eq!(
            card.render(false, false),
            "[⚠️Kernel old · ✅Sync] HMA-OSS | 6 apps · 187 pairs"
        );
        let mismatched = PolicyState {
            version_code: 19,
            state_version: 2,
            ..legacy
        };
        let card = Card::snapshot_with_version(&status, true, Some(mismatched), 20);
        assert_eq!(
            card.render(true, false),
            "[⚠️内核版本不符 · ✅同步] HMA-OSS | 6 个应用 · 187 对规则"
        );
        assert_eq!(
            card.render(false, false),
            "[⚠️Kernel version mismatch · ✅Sync] HMA-OSS | 6 apps · 187 pairs"
        );
        // An unreadable module.prop (expected 0) cannot judge a known version.
        let card = Card::snapshot_with_version(&status, true, Some(mismatched), 0);
        assert_eq!(
            card.render(true, false),
            "[✅内核 · ✅同步] HMA-OSS | 6 个应用 · 187 对规则"
        );
    }

    #[test]
    fn degraded_name_sync_marks_ready_card_without_changing_normal_text() {
        let status = active();
        let normal =
            Card::snapshot_with_name_sync(&status, true, observed(187), 20, NameSync::Ok);
        assert_eq!(
            normal.render(true, false),
            "[✅内核 · ✅同步] HMA-OSS | 6 个应用 · 187 对规则"
        );
        let unsupported =
            Card::snapshot_with_name_sync(&status, true, observed(187), 20, NameSync::Unsupported);
        assert_eq!(unsupported.render(false, false), normal.render(false, false));
        let degraded =
            Card::snapshot_with_name_sync(&status, true, observed(187), 20, NameSync::Degraded);
        assert_eq!(
            degraded.render(true, false),
            "[✅内核 · ⚠️同步(路径表异常)] HMA-OSS | 6 个应用 · 187 对规则"
        );
        assert_eq!(
            degraded.render(false, false),
            "[✅Kernel · ⚠️Sync(path table error)] HMA-OSS | 6 apps · 187 pairs"
        );
        assert_eq!(
            degraded.render(true, true),
            "[✅内核 · ⚠️同步(路径表异常)] HMA-OSS\n6 个应用 · 187 对规则"
        );
        assert_eq!(degraded.render(false, false).lines().count(), 1);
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
                zwc: Default::default(),
                abi: Default::default(),
                version_code: 20,
                state_version: 2,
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
