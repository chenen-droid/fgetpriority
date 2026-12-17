// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use crate::guard::{Action, Guard, Observation};
use crate::hma::{self, HmaRules};
use crate::packages::PackageDb;
use crate::policy::{self, Pair};
use serde_json::{json, Value};
use std::cell::Cell;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static NEXT: AtomicU64 = AtomicU64::new(1);

struct Fixture(PathBuf);

impl Fixture {
    fn new(label: &str) -> Self {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fgp-test-{label}-{}-{n}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn rules_from(root: Value, cache: Option<Value>) -> HmaRules {
    hma::parse_value_for_test(&root, cache.as_ref()).expect("object root")
}

fn scope_rule() -> Value {
    json!({
        "templates": {
            "tpl": {"appList": ["com.target.tpl", "com.google.android.gms"]}
        },
        "ignoredPackagesForPresets": ["com.target.ignored"],
        "scope": {
            "com.caller.black": {
                "applyTemplates": ["tpl"],
                "extraAppList": ["com.target.extra"],
                "applyPresets": ["root_apps"]
            },
            "com.caller.white": {
                "useWhitelist": true,
                "extraOppositeAppList": ["com.target.opp"],
                "applyTemplates": ["tpl"]
            },
            "org.frknkrc44.hma_oss": {
                "extraAppList": ["com.target.extra"]
            }
        }
    })
}

#[test]
fn config_json_validates_size_shape_and_trailing_data() {
    let dir = Fixture::new("json");
    let path = dir.0.join("config.json");
    assert!(matches!(
        config::load_json(&path),
        Err(config::JsonError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound
    ));
    fs::write(&path, b"").unwrap();
    assert!(matches!(
        config::load_json(&path),
        Err(config::JsonError::Invalid)
    ));
    for bad in [&b"{"[..], b"[] trailing", b"{\"scope\":{}}x"] {
        fs::write(&path, bad).unwrap();
        assert!(matches!(
            config::load_json(&path),
            Err(config::JsonError::Invalid)
        ));
    }
    fs::write(&path, br#"{"scope":{"test.app":{}}}"#).unwrap();
    let value = config::load_json(&path).unwrap();
    assert!(value.get("scope").is_some());
    fs::File::create(&path)
        .unwrap()
        .set_len(config::MAX_JSON_BYTES + 1)
        .unwrap();
    assert!(matches!(
        config::load_json(&path),
        Err(config::JsonError::Invalid)
    ));
    assert!(config::load_json(&dir.0).is_err());
}

#[test]
fn config_discovery_picks_latest_modified_file() {
    let dir = Fixture::new("discovery");
    let root_a = dir.0.join("misc");
    let root_b = dir.0.join("system");
    fs::create_dir_all(&root_a).unwrap();
    fs::create_dir_all(&root_b).unwrap();
    fs::create_dir_all(root_a.join("unrelated")).unwrap();
    let old_dir = root_a.join("hide_my_applist_old");
    let new_dir = root_b.join("hide_my_applist_new");
    fs::create_dir_all(&old_dir).unwrap();
    fs::create_dir_all(&new_dir).unwrap();
    let old_cfg = old_dir.join("config.json");
    let new_cfg = new_dir.join("config.json");
    fs::write(&old_cfg, b"{}").unwrap();
    fs::write(&new_cfg, b"{}").unwrap();
    // Make the second file strictly newer regardless of filesystem granularity.
    let newer = std::time::SystemTime::now() + Duration::from_secs(5);
    fs::File::options()
        .write(true)
        .open(&new_cfg)
        .unwrap()
        .set_modified(newer)
        .unwrap();
    let found = config::find_config(&[root_a.clone(), root_b.clone()]).unwrap();
    assert_eq!(found.path, new_cfg);
    assert_eq!(found.dir, new_dir);
    fs::remove_dir_all(&root_b).unwrap();
    let found = config::find_config(&[root_a, root_b]).unwrap();
    assert_eq!(found.path, old_cfg);
}

#[test]
fn hma_rule_semantics_match_reference() {
    let rules = rules_from(scope_rule(), None);
    assert_eq!(rules.app_count(), 3);
    // Manager never hides; reserved names are never hidden; self is never hidden.
    assert!(!rules.should_hide(hma::MANAGER_PACKAGE, "com.target.extra", false));
    assert!(!rules.should_hide("com.caller.black", "android", false));
    assert!(!rules.should_hide("android", "com.target.extra", false));
    assert!(!rules.should_hide("com.caller.black", "com.caller.black", false));
    // Caller without a scope entry hides nothing.
    assert!(!rules.should_hide("com.unlisted", "com.target.extra", false));
    // Blacklist extraAppList.
    assert!(rules.should_hide("com.caller.black", "com.target.extra", false));
    // Template hit on blacklist.
    assert!(rules.should_hide("com.caller.black", "com.target.tpl", false));
    // Preset hit (root_apps includes com.valhalla.thor).
    assert!(rules.should_hide("com.caller.black", "com.valhalla.thor", false));
    // ignoredPackagesForPresets disables the preset hit.
    let mut root = scope_rule();
    root["scope"]["com.caller.black"]["applyPresets"] = json!(["root_apps"]);
    let ignored = rules_from(
        json!({
            "ignoredPackagesForPresets": ["com.valhalla.thor"],
            "scope": {
                "com.caller.black": {"applyPresets": ["root_apps"]}
            }
        }),
        None,
    );
    assert!(!ignored.should_hide("com.caller.black", "com.valhalla.thor", false));
    // Whitelist mode: extraOppositeAppList forces hiding, template only hides non-system.
    let white = rules_from(
        json!({
            "templates": {"tpl": {"appList": ["com.target.tpl"]}},
            "scope": {
                "com.caller.white": {
                    "useWhitelist": true,
                    "excludeSystemApps": true,
                    "extraOppositeAppList": ["com.target.opp"],
                    "applyTemplates": ["tpl"]
                }
            }
        }),
        None,
    );
    assert!(white.should_hide("com.caller.white", "com.target.opp", false));
    assert!(!white.should_hide("com.caller.white", "com.target.tpl", false));
    assert!(white.should_hide("com.caller.white", "com.other.pkg", false));
    assert!(!white.should_hide("com.caller.white", "com.other.pkg", true));
    // Whitelist with excludeSystemApps=false still hides system targets.
    let white_keep_system = rules_from(
        json!({
            "scope": {
                "com.caller.white": {"useWhitelist": true, "excludeSystemApps": false}
            }
        }),
        None,
    );
    assert!(white_keep_system.should_hide("com.caller.white", "com.any.pkg", true));

    // GMS ignore applies to template and preset paths, but not extraAppList.
    let gms = rules_from(
        json!({
            "templates": {"tpl": {"appList": ["com.risky.pkg"]}},
            "scope": {
                "com.google.android.gms": {
                    "applyTemplates": ["tpl"],
                    "applyPresets": ["root_apps"],
                    "extraAppList": ["com.risky.extra"]
                }
            }
        }),
        Some(json!({
            "cache": {"root_apps": ["com.risky.pkg", "com.risky.custom"]},
            "riskyPackageCache": ["com.risky.pkg", "com.risky.custom", "com.risky.extra"]
        })),
    );
    assert!(!gms.should_hide("com.google.android.gms", "com.risky.pkg", false));
    assert!(!gms.should_hide("com.google.android.gms", "com.risky.custom", false));
    assert!(gms.should_hide("com.google.android.gms", "com.risky.extra", false));
    // Preset hit returns !is_gms_ignored even in whitelist mode.
    let preset_white = rules_from(
        json!({
            "scope": {"com.caller.white": {"useWhitelist": true, "applyPresets": ["custom_preset"]}}
        }),
        Some(json!({"cache": {"custom_preset": ["com.target.preset"]}})),
    );
    assert!(preset_white.should_hide("com.caller.white", "com.target.preset", false));
    // AnyDesk is always in the GMS ignore set.
    let gms_anydesk = rules_from(
        json!({
            "scope": {"com.android.vending": {"applyTemplates": ["tpl"]}},
            "templates": {"tpl": {"appList": ["com.anydesk.anydeskandroid"]}}
        }),
        None,
    );
    assert!(!gms_anydesk.should_hide("com.android.vending", "com.anydesk.anydeskandroid", false));
}

#[test]
fn hma_handles_wrong_types_gracefully() {
    let rules = rules_from(
        json!({
            "scope": {
                "com.caller": {
                    "useWhitelist": "yes",
                    "excludeSystemApps": 3,
                    "extraAppList": [7, "com.target", null],
                    "applyTemplates": "not-an-array",
                    "applyPresets": []
                },
                "not-an-object": 5
            },
            "templates": {"bad": 1}
        }),
        None,
    );
    assert_eq!(rules.app_count(), 1);
    assert!(rules.should_hide("com.caller", "com.target", false));
}

fn sample_db() -> PackageDb {
    let mut db = PackageDb::new();
    db.add("com.caller.black", 10100);
    db.add("com.caller.white", 10101);
    db.add("com.target.extra", 10200);
    db.add("com.target.tpl", 10201);
    db.add("com.target.opp", 10202);
    db.add("com.valhalla.thor", 10203);
    db.add("com.system.target", 10204);
    db.add("com.low.uid", 9999);
    db.add("com.high.uid", 20000);
    db.add("org.frknkrc44.hma_oss", 10300);
    db
}

#[test]
fn policy_build_sorts_dedupes_and_filters_uid_range() {
    let rules = rules_from(scope_rule(), None);
    let db = sample_db();
    let pairs = policy::build(&rules, &db);
    assert!(pairs.windows(2).all(|w| w[0] < w[1]));
    // Blacklist caller hides its listed/template/preset targets; whitelist caller
    // hides every other in-range package except its template-listed target.
    let expected: Vec<(u32, u32)> = vec![
        (10100, 10200),
        (10100, 10201),
        (10100, 10203),
        (10101, 10100),
        (10101, 10200),
        (10101, 10202),
        (10101, 10203),
        (10101, 10204),
        (10101, 10300),
    ];
    let got: Vec<(u32, u32)> = pairs.iter().map(|p| (p.caller, p.target)).collect();
    assert_eq!(got, expected);
    assert!(!pairs.iter().any(|p| p.target == 9999 || p.target == 20000));
    assert!(!pairs.iter().any(|p| p.caller == 10300));

    // Shared appId between two scope packages collapses to a single pair.
    let mut db2 = PackageDb::new();
    db2.add("com.caller.black", 10100);
    db2.add("com.target.extra", 10200);
    let mut root = scope_rule();
    root["scope"]["com.caller.black2"] = json!({"extraAppList": ["com.target.extra"]});
    let mut db3 = db2;
    db3.add("com.caller.black2", 10100);
    let shared = policy::build(&rules_from(root, None), &db3);
    assert_eq!(
        shared,
        vec![Pair {
            caller: 10100,
            target: 10200
        }]
    );
}

#[test]
fn package_database_parses_all_sources() {
    let mut db = PackageDb::new();
    let list = b"# comment line\n\
shared_user 1000\n\
com.example.one 10123 0 /data/user/0/com.example.one default:targetSdkVersion=33\n\
com.example.two 12345678 0 /data/user/0/com.example.two\n\
com.example.zero 0 0\n\
badline\n\
com.example.neg -5 0\n\
com.example.one 10456 0\n";
    assert!(db.parse_packages_list(list));
    assert_eq!(db.find("com.example.one").unwrap().appid, 10123);
    assert_eq!(db.find("com.example.two").unwrap().appid, 45678);
    assert_eq!(db.find("com.example.zero").unwrap().appid, 0);
    assert!(db.find("badline").is_none());
    assert!(db.find("shared_user").is_none());
    assert!(db.find("# comment line").is_none());

    let mut cmd = PackageDb::new();
    cmd.parse_cmd_uids(b"package:com.cmd.a uid:10200\r\npackage:com.cmd.b uid:10300\nignored\n");
    assert_eq!(cmd.find("com.cmd.a").unwrap().appid, 10200);
    assert_eq!(cmd.find("com.cmd.b").unwrap().appid, 10300);
    cmd.parse_system_flags(b"package:com.cmd.a\r\npackage:com.unknown\n");
    assert!(cmd.find("com.cmd.a").unwrap().system);
    assert!(!cmd.find("com.cmd.b").unwrap().system);

    let mut empty = PackageDb::new();
    assert!(!empty.parse_packages_list(b""));
    assert!(empty.is_empty());
}

#[test]
fn guard_pushes_once_and_skips_identical_state() {
    let mut guard = Guard::default();
    let pushes = std::cell::RefCell::new(Vec::new());
    let apply = |pairs: &[Pair]| {
        pushes.borrow_mut().push(pairs.to_vec());
        Ok(())
    };
    let one = vec![Pair {
        caller: 10100,
        target: 10200,
    }];
    assert_eq!(
        guard
            .process(
                || Observation::Rules(one.clone()),
                |p| apply(p),
                Duration::ZERO
            )
            .unwrap(),
        Action::Applied
    );
    assert_eq!(
        guard
            .process(
                || Observation::Rules(one.clone()),
                |p| apply(p),
                Duration::ZERO
            )
            .unwrap(),
        Action::Unchanged
    );
    // Unchanged does not call apply.
    assert_eq!(pushes.borrow().len(), 1);
    assert_eq!(pushes.borrow()[0], one);
    // Changing back to empty rules pushes an empty policy.
    assert_eq!(
        guard
            .process(
                || Observation::Rules(Vec::new()),
                |p| apply(p),
                Duration::ZERO
            )
            .unwrap(),
        Action::Applied
    );
    assert!(pushes.borrow().last().unwrap().is_empty());
}

#[test]
fn guard_confirms_invalid_input_before_clearing() {
    let rules = vec![Pair {
        caller: 10100,
        target: 10200,
    }];
    // Transient invalid state that recovers within the grace window: no clear.
    let mut guard = Guard::default();
    let calls = Cell::new(0);
    let observations = [
        Observation::Invalid("missing".into()),
        Observation::Rules(rules.clone()),
    ];
    let action = guard
        .process(
            || {
                let i = calls.get();
                calls.set(i + 1);
                observations[i.min(1)].clone()
            },
            |pairs| {
                assert_eq!(pairs, rules.as_slice());
                Ok(())
            },
            Duration::from_millis(1),
        )
        .unwrap();
    assert_eq!(calls.get(), 2);
    assert_eq!(action, Action::Applied);

    // Invalid state that persists past the grace window clears the table.
    let mut guard = Guard::default();
    let clears = Cell::new(0);
    let action = guard
        .process(
            || Observation::Invalid("missing".into()),
            |pairs| {
                clears.set(clears.get() + 1);
                assert!(pairs.is_empty());
                Ok(())
            },
            Duration::from_millis(1),
        )
        .unwrap();
    assert_eq!(action, Action::Cleared);
    assert_eq!(clears.get(), 1);
}

#[test]
fn guard_clears_once_per_invalid_episode_and_retries_failures() {
    let mut guard = Guard::default();
    let applies = Cell::new(0);
    let fail = Cell::new(true);
    let apply = |pairs: &[Pair]| {
        applies.set(applies.get() + 1);
        if fail.get() {
            return Err(std::io::Error::other("simulated failure"));
        }
        assert!(pairs.is_empty());
        Ok(())
    };
    // First clear attempt fails, so state stays unlatched.
    assert!(guard
        .process(
            || Observation::Invalid("bad".into()),
            |p| apply(p),
            Duration::ZERO
        )
        .is_err());
    assert_eq!(applies.get(), 1);
    fail.set(false);
    assert_eq!(
        guard
            .process(
                || Observation::Invalid("bad".into()),
                |p| apply(p),
                Duration::ZERO
            )
            .unwrap(),
        Action::Cleared
    );
    assert_eq!(applies.get(), 2);
    // Same invalid state stays latched without another clear.
    assert_eq!(
        guard
            .process(
                || Observation::Invalid("empty".into()),
                |p| apply(p),
                Duration::ZERO
            )
            .unwrap(),
        Action::Latched
    );
    assert_eq!(applies.get(), 2);
    // Recovering with rules resets the latch and pushes them.
    let rules = vec![Pair {
        caller: 10100,
        target: 10200,
    }];
    assert_eq!(
        guard
            .process(
                || Observation::Rules(rules.clone()),
                |p| {
                    assert_eq!(p, rules.as_slice());
                    Ok(())
                },
                Duration::ZERO
            )
            .unwrap(),
        Action::Applied
    );
    // A new invalid episode clears again.
    assert_eq!(
        guard
            .process(
                || Observation::Rules(Vec::new()),
                |_| Ok(()),
                Duration::ZERO
            )
            .unwrap(),
        Action::Applied
    );
    assert_eq!(
        guard
            .process(
                || Observation::Invalid("bad".into()),
                |p| {
                    assert!(p.is_empty());
                    Ok(())
                },
                Duration::ZERO
            )
            .unwrap(),
        Action::Cleared
    );
    // Transient failures never touch the table.
    assert!(guard
        .process(
            || Observation::Failure("package db".into()),
            |_| panic!("apply must not be called"),
            Duration::ZERO
        )
        .is_err());
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod device {
    use super::*;
    use crate::watch::{Wake, Watcher};
    use std::io::Read;
    use std::time::Instant;

    const DEADLINE: Duration = Duration::from_secs(2);

    #[test]
    fn inotify_filters_unrelated_events_and_handles_replacement() {
        let dir = Fixture::new("watch");
        let root = dir.0.join("misc");
        let config_dir = root.join("hide_my_applist_test");
        fs::create_dir_all(&config_dir).unwrap();
        let config = config_dir.join("config.json");
        let other_in_root = root.join("other_dir");
        let other_in_dir = config_dir.join("unrelated.json");
        let watcher = Watcher::new(&[root.clone()], &[config_dir.clone()]).unwrap();

        // Unrelated changes must time out instead of blocking or waking.
        fs::create_dir(&other_in_root).unwrap();
        fs::write(&other_in_dir, b"x").unwrap();
        assert_eq!(
            watcher.wait(Duration::from_millis(80)).unwrap(),
            Wake::Timeout
        );

        fs::write(&config, b"{}").unwrap();
        assert_eq!(watcher.wait(DEADLINE).unwrap(), Wake::Changed);
        assert_eq!(
            watcher.wait(Duration::from_millis(80)).unwrap(),
            Wake::Timeout
        );

        // Atomic replace via temp file + rename.
        let temp = config_dir.join("tmpfile");
        fs::write(&temp, b"{}").unwrap();
        fs::rename(&temp, &config).unwrap();
        assert_eq!(watcher.wait(DEADLINE).unwrap(), Wake::Changed);

        fs::remove_file(&config).unwrap();
        assert_eq!(watcher.wait(DEADLINE).unwrap(), Wake::Changed);
    }

    #[test]
    fn inotify_reports_reattach_when_watched_directory_disappears() {
        let dir = Fixture::new("reattach");
        let watched = dir.0.join("hide_my_applist_dir");
        fs::create_dir(&watched).unwrap();
        let watcher = Watcher::new(&[], &[watched.clone()]).unwrap();
        fs::remove_dir(&watched).unwrap();
        let wake = watcher.wait(DEADLINE).unwrap();
        assert!(matches!(wake, Wake::Reattach | Wake::Changed));
    }

    #[test]
    fn repeated_watchers_do_not_leak_descriptors() {
        let dir = Fixture::new("fd");
        let root = dir.0.join("misc");
        let config_dir = root.join("hide_my_applist_fd");
        fs::create_dir_all(&config_dir).unwrap();
        fs::write(config_dir.join("config.json"), b"{}").unwrap();
        let fd_count = || fs::read_dir("/proc/self/fd").unwrap().count();
        for _ in 0..20 {
            let watcher = Watcher::new(&[root.clone()], &[config_dir.clone()]).unwrap();
            drop(watcher);
        }
        let before = fd_count();
        for _ in 0..500 {
            let watcher = Watcher::new(&[root.clone()], &[config_dir.clone()]).unwrap();
            assert_eq!(
                watcher.wait(Duration::from_millis(1)).unwrap(),
                Wake::Timeout
            );
            drop(watcher);
        }
        let after = fd_count();
        assert!(after <= before + 2, "fds before={before} after={after}");
    }

    #[test]
    fn repeated_config_load_and_build_do_not_grow_memory_or_fds() {
        let dir = Fixture::new("memory");
        let config_dir = dir.0.join("hide_my_applist_mem");
        fs::create_dir_all(&config_dir).unwrap();
        let config = config_dir.join("config.json");
        let doc = json!({
            "ignoredPackagesForPresets": ["com.example.ignored"],
            "templates": {"blocked": {"appList": ["com.example.target"]}},
            "scope": {
                "com.example.caller": {
                    "applyTemplates": ["blocked"],
                    "applyPresets": ["root_apps"],
                    "extraAppList": ["com.example.extra"],
                    "note": "x".repeat(65536)
                }
            }
        });
        let bytes = serde_json::to_vec(&doc).unwrap();
        fs::write(&config, &bytes).unwrap();
        let mut db = PackageDb::new();
        db.add("com.example.caller", 10100);
        db.add("com.example.target", 10200);
        db.add("com.example.extra", 10201);
        db.add("com.valhalla.thor", 10202);

        let fd_count = || fs::read_dir("/proc/self/fd").unwrap().count();
        let rss_kb = || -> u64 {
            let status = fs::read_to_string("/proc/self/status").unwrap();
            status
                .lines()
                .find(|line| line.starts_with("VmRSS:"))
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|n| n.parse().ok())
                .unwrap_or(0)
        };
        let cycle = || {
            let value = config::load_json(&config).unwrap();
            let rules = hma::parse_value_for_test(&value, None).unwrap();
            let pairs = policy::build(&rules, &db);
            assert_eq!(pairs.len(), 3);
        };
        for _ in 0..200 {
            cycle();
        }
        let fd_before = fd_count();
        let rss_before = rss_kb();
        for _ in 0..2000 {
            cycle();
        }
        let fd_after = fd_count();
        let rss_after = rss_kb();
        assert!(fd_after <= fd_before + 2, "fds {fd_before} -> {fd_after}");
        assert!(
            rss_after <= rss_before + 2048,
            "rss {rss_before} KiB -> {rss_after} KiB"
        );
    }

    #[test]
    fn daemon_loop_applies_clears_on_invalid_and_recovers() {
        use crate::daemon;
        let dir = Fixture::new("daemon");
        let root = dir.0.join("misc");
        let config_dir = root.join("hide_my_applist_test");
        fs::create_dir_all(&config_dir).unwrap();
        let config_path = config_dir.join("config.json");
        let db = crate::packages::load().expect("package database");
        // Pick any two distinct in-range app packages on this device.
        let mut chosen = None;
        'outer: for caller in db.entries() {
            if !(10000..=19999).contains(&caller.appid)
                || caller.name == hma::MANAGER_PACKAGE
                || hma::is_reserved(&caller.name)
            {
                continue;
            }
            for target in db.entries() {
                if (10000..=19999).contains(&target.appid)
                    && target.name != caller.name
                    && !hma::is_reserved(&target.name)
                {
                    chosen = Some((caller.name.clone(), target.name.clone()));
                    break 'outer;
                }
            }
        }
        let (caller, target) = chosen.expect("at least two app packages");
        let doc = serde_json::to_vec(&json!({
            "scope": {caller.clone(): {"extraAppList": [target.clone()]}}
        }))
        .unwrap();
        fs::write(&config_path, &doc).unwrap();

        let (tx, rx) = std::sync::mpsc::channel::<Vec<Pair>>();
        let roots = vec![root.clone()];
        let handle = std::thread::spawn(move || {
            let _ = daemon::run_loop_for_test(&roots, move |pairs| {
                tx.send(pairs.to_vec())
                    .map_err(|_| std::io::Error::other("channel closed"))?;
                Ok(())
            });
        });

        let first = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("initial apply");
        assert!(!first.is_empty());

        // Removing the config file clears the stale table after confirmation.
        fs::remove_file(&config_path).unwrap();
        let cleared = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("clear apply");
        assert!(cleared.is_empty());

        // Writing it back reapplies the rules.
        fs::write(&config_path, &doc).unwrap();
        let restored = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("restored apply");
        assert_eq!(restored, first);

        // Removing the whole config directory also clears and requires a
        // fresh watch when it returns.
        fs::remove_dir_all(&config_dir).unwrap();
        let cleared_again = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("second clear apply");
        assert!(cleared_again.is_empty());
        fs::create_dir_all(&config_dir).unwrap();
        fs::write(&config_path, &doc).unwrap();
        let restored_again = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("second restored apply");
        assert_eq!(restored_again, first);

        // SIGTERM must interrupt the watcher wait and end the loop.
        let rc = unsafe { libc::kill(libc::getpid(), libc::SIGTERM) };
        assert_eq!(rc, 0);
        handle.join().unwrap();
    }

    #[test]
    fn wait_returns_promptly_with_no_events() {
        let dir = Fixture::new("timeout");
        let root = dir.0.join("misc");
        fs::create_dir_all(&root).unwrap();
        let watcher = Watcher::new(&[root], &[]).unwrap();
        let start = Instant::now();
        assert_eq!(
            watcher.wait(Duration::from_millis(120)).unwrap(),
            Wake::Timeout
        );
        let elapsed = start.elapsed();
        assert!(elapsed >= Duration::from_millis(100));
        assert!(elapsed < Duration::from_secs(1));
        let _ = fs::File::open(&dir.0).unwrap().read(&mut [0u8; 0]);
    }
}
