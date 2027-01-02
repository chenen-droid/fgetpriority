// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use crate::guard::{Action, Guard, Observation};
use crate::hma::{self, HmaRules};
use crate::packages::PackageDb;
use crate::policy::{self, Pair};
use crate::state::{self, Paths, RequestCommand, Status};
use crate::sync::{self, ResolveError, Resolved};
use serde_json::{json, Value};
use std::cell::{Cell, RefCell};
use std::fs;
use std::io;
use std::path::PathBuf;
use std::rc::Rc;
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
    hma::parse_value(&root, cache.as_ref()).expect("valid config")
}

fn write_config(root: &std::path::Path, content: &str) -> PathBuf {
    let dir = root.join("hide_my_applist_test");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.json");
    fs::write(&path, content).unwrap();
    path
}

fn observe_resolved(
    roots: &[PathBuf],
    load: impl FnOnce() -> Result<PackageDb, String>,
) -> Observation {
    match sync::resolve_with(roots, load) {
        Ok(resolved) if resolved.is_empty_scope() => Observation::Empty("empty scope".into()),
        Ok(resolved) => Observation::Rules(resolved.pairs),
        Err(ResolveError::Config(message) | ResolveError::Missing(message)) => {
            Observation::Invalid(message)
        }
        Err(ResolveError::Other(message)) => Observation::Failure(message),
    }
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
    let root = scope_rule();
    assert_eq!(
        root["scope"]["com.caller.black"]["applyPresets"],
        json!(["root_apps"])
    );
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
fn hma_rejects_malformed_known_fields() {
    for bad in [
        json!([]),
        json!({"scope": []}),
        json!({"scope": null}),
        json!({"scope": {"x": 123}}),
        json!({"scope": {"x": {"useWhitelist": "yes"}}}),
        json!({"scope": {"x": {"excludeSystemApps": 1}}}),
        json!({"scope": {"x": {"extraAppList": [7]}}}),
        json!({"scope": {"x": {"extraAppList": "com.target"}}}),
        json!({"scope": {"x": {"applyTemplates": "not-an-array"}}}),
        json!({"scope": {"x": {"extraOppositeAppList": [null]}}}),
        json!({"templates": {"bad": 1}}),
        json!({"templates": []}),
        json!({"templates": {"t": {"appList": "x"}}}),
        json!({"ignoredPackagesForPresets": "x"}),
        json!({"ignoredPackagesForPresets": [3]}),
    ] {
        assert!(
            matches!(
                hma::parse_value(&bad, None),
                Err(hma::ConfigError::Malformed)
            ),
            "{bad}"
        );
    }
    // Unknown fields and missing optional fields stay compatible.
    let ok = hma::parse_value(
        &json!({
            "unknownTop": 1,
            "scope": {"com.caller": {"futureField": true, "useWhitelist": true}}
        }),
        None,
    )
    .unwrap();
    assert_eq!(ok.app_count(), 1);
    assert!(ok.should_hide("com.caller", "com.other", false));
    // Missing or empty scope is valid but has no scoped apps.
    for empty in [json!({}), json!({"scope": {}})] {
        let rules = hma::parse_value(&empty, None).unwrap();
        assert_eq!(rules.app_count(), 0);
    }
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
    let pairs = policy::build(&rules, &db).unwrap();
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
    let shared = policy::build(&rules_from(root, None), &db3).unwrap();
    assert_eq!(
        shared,
        vec![Pair {
            caller: 10100,
            target: 10200
        }]
    );
}

#[test]
fn system_flags_are_only_requested_when_an_installed_whitelist_needs_them() {
    let db = sample_db();
    let blacklist = rules_from(
        json!({"scope": {"com.caller.black": {"extraAppList": ["com.target.extra"]}}}),
        None,
    );
    assert!(!blacklist.needs_system_flags(&db));
    let whitelist = rules_from(
        json!({"scope": {"com.caller.white": {"useWhitelist": true}}}),
        None,
    );
    assert!(whitelist.needs_system_flags(&db));
    let whitelist_all = rules_from(
        json!({
            "scope": {
                "com.caller.white": {
                    "useWhitelist": true,
                    "excludeSystemApps": false
                }
            }
        }),
        None,
    );
    assert!(!whitelist_all.needs_system_flags(&db));
    // A stale whitelist scope entry for an uninstalled package cannot emit
    // any pair, so it must not force the system-package query.
    let stale = rules_from(
        json!({"scope": {"com.uninstalled.white": {"useWhitelist": true}}}),
        None,
    );
    assert!(!stale.needs_system_flags(&db));

    let fixture = Fixture::new("needs-system");
    let root = fixture.0.join("misc");
    fs::create_dir_all(&root).unwrap();
    write_config(
        &root,
        r#"{"scope":{"com.caller.black":{"extraAppList":["com.target.extra"]}}}"#,
    );
    let seen = Cell::new(None);
    let resolved = sync::resolve_with_rules(&[root.clone()], |rules| {
        seen.set(Some(rules.needs_system_flags(&sample_db())));
        Ok(Rc::new(RefCell::new(sample_db())))
    })
    .unwrap();
    assert_eq!(seen.get(), Some(false));
    assert_eq!(resolved.pairs.len(), 1);

    let fixture = Fixture::new("needs-system-whitelist");
    let root = fixture.0.join("misc");
    fs::create_dir_all(&root).unwrap();
    write_config(
        &root,
        r#"{"scope":{"com.caller.white":{"useWhitelist":true}}}"#,
    );
    let seen = Cell::new(None);
    let _ = sync::resolve_with_rules(&[root], |rules| {
        seen.set(Some(rules.needs_system_flags(&sample_db())));
        Ok(Rc::new(RefCell::new(sample_db())))
    })
    .unwrap();
    assert_eq!(seen.get(), Some(true));
}

#[test]
fn resolved_names_cover_callers_targets_and_shared_appid_packages() {
    let fixture = Fixture::new("names");
    let root = fixture.0.join("misc");
    fs::create_dir_all(&root).unwrap();
    write_config(
        &root,
        r#"{"scope":{"com.caller.black":{"extraAppList":["com.target.extra"]}}}"#,
    );
    let mut db = sample_db();
    // A second package sharing the target's appId must keep its own name so
    // its Android/data directory can be matched by the kernel.
    db.add("com.target.alias", 10200);
    let resolved = sync::resolve_with(&[root], || Ok(db)).unwrap();
    let names: Vec<(u32, &str)> = resolved
        .names
        .iter()
        .map(|entry| (entry.appid, entry.name.as_str()))
        .collect();
    assert_eq!(
        names,
        vec![
            (10100, "com.caller.black"),
            (10200, "com.target.extra"),
            (10200, "com.target.alias"),
        ]
    );
}

#[test]
fn invalid_package_names_are_skipped_and_table_encodes() {
    let fixture = Fixture::new("names-invalid");
    let root = fixture.0.join("misc");
    fs::create_dir_all(&root).unwrap();
    write_config(
        &root,
        r#"{"scope":{"com.caller.black":{"extraAppList":["com.target.extra"]}}}"#,
    );
    let mut db = sample_db();
    db.add("com.example$bad", 10200);
    db.add("com.foo", 10100);
    db.add(&"a".repeat(300), 10200);
    let resolved = sync::resolve_with(&[root], || Ok(db)).unwrap();
    let names: Vec<(u32, &str)> = resolved
        .names
        .iter()
        .map(|entry| (entry.appid, entry.name.as_str()))
        .collect();
    assert!(names.contains(&(10100, "com.foo")));
    assert!(names.contains(&(10100, "com.caller.black")));
    assert!(names.contains(&(10200, "com.target.extra")));
    assert!(!names.iter().any(|(_, name)| *name == "com.example$bad"));
    assert!(!names.iter().any(|(_, name)| name.len() > 255));
    let encoded = netlink::encode_names(&resolved.names).unwrap();
    assert!(!encoded.is_empty());
}

#[test]
fn app_dir_cache_is_shared_and_failed_query_keeps_flags() {
    let fixture = Fixture::new("app-dir-cache");
    let root = fixture.0.join("misc");
    fs::create_dir_all(&root).unwrap();
    write_config(
        &root,
        r#"{"scope":{"com.caller.black":{"extraAppList":["com.target.extra"]}}}"#,
    );
    let shared = Rc::new(RefCell::new(sample_db()));
    let first_calls = Cell::new(0);
    let out = b"package:/data/app/~~a==/com.target.extra-b==/base.apk=com.target.extra\n".to_vec();
    let out1 = out.clone();
    let first = sync::resolve_with_rules_using(
        &[root.clone()],
        |_| Ok(Rc::clone(&shared)),
        |db| {
            first_calls.set(first_calls.get() + 1);
            db.load_app_dirs_with(|| Some(out1))
        },
    )
    .unwrap();
    assert_eq!(first_calls.get(), 1);
    let target = first
        .names
        .iter()
        .find(|entry| entry.name == "com.target.extra")
        .unwrap();
    assert_ne!(target.flags & netlink::NAME_FLAG_APP_DIR, 0);

    // Same cached database: app_dir already loaded, backend is not called.
    let hit_calls = Cell::new(0);
    let second = sync::resolve_with_rules_using(
        &[root.clone()],
        |_| Ok(Rc::clone(&shared)),
        |db| {
            hit_calls.set(hit_calls.get() + 1);
            db.load_app_dirs()
        },
    )
    .unwrap();
    assert_eq!(hit_calls.get(), 0);
    assert_eq!(second.names, first.names);

    // A failed query after a previous success keeps the cached flags.
    let mut db = sample_db();
    assert!(db.load_app_dirs_with(|| Some(out)));
    assert_eq!(db.find("com.target.extra").unwrap().app_dir, Some(true));
    assert!(!db.load_app_dirs_with(|| None));
    assert_eq!(db.find("com.target.extra").unwrap().app_dir, Some(true));

    // Never loaded: APP_DIR stays unset even for non-system packages.
    let shared_fail = Rc::new(RefCell::new(sample_db()));
    let fail_calls = Cell::new(0);
    let failed = sync::resolve_with_rules_using(
        &[root],
        |_| Ok(Rc::clone(&shared_fail)),
        |db| {
            fail_calls.set(fail_calls.get() + 1);
            db.load_app_dirs_with(|| None)
        },
    )
    .unwrap();
    assert_eq!(fail_calls.get(), 1);
    assert!(failed
        .names
        .iter()
        .all(|entry| entry.flags & netlink::NAME_FLAG_APP_DIR == 0));
    assert!(shared_fail
        .borrow()
        .entries()
        .iter()
        .all(|entry| !entry.has_app_dir()));
}

#[test]
fn package_database_parses_all_sources() {
    let mut db = PackageDb::new();
    let list = b"# comment line\n\
shared_user 1000\n\
com.example.one 10123 0 /data/user/0/com.example.one default:targetSdkVersion=33\n\
com.example.two 12345678 0 /data/user/0/com.example.two\n\
com.example.work 10010 0 /data/user/10/com.example.work\n\
com.example.zero 0 0\n\
badline\n\
com.example.neg -5 0\n\
com.example.one 10456 0\n";
    assert!(db.parse_packages_list(list));
    assert_eq!(db.find("com.example.one").unwrap().appid, 10123);
    assert_eq!(db.find("com.example.two").unwrap().appid, 45678);
    assert_eq!(db.find("com.example.zero").unwrap().appid, 0);
    assert!(db.find("com.example.one").unwrap().has_data_dir());
    assert!(!db.find("com.example.work").unwrap().has_data_dir());
    assert!(db.find("com.example.zero").unwrap().has_data_dir());
    assert!(db.find("badline").is_none());
    assert!(db.find("shared_user").is_none());
    assert!(db.find("# comment line").is_none());

    assert!(db.parse_cmd_paths(
        b"package:/data/app/~~abc==/com.example.one-def==/base.apk=com.example.one\n\
package:/system/priv-app/Foo/Foo.apk=com.example.two\n"
    ));
    assert_eq!(db.find("com.example.one").unwrap().app_dir, Some(true));
    assert_eq!(db.find("com.example.two").unwrap().app_dir, Some(false));
    assert_eq!(db.find("com.example.zero").unwrap().app_dir, None);
    assert!(!db.parse_cmd_paths(b"package:/data/app/x\n"));
    assert!(!db.parse_cmd_paths(b""));
    // Failed path queries keep earlier flags untouched.
    assert_eq!(db.find("com.example.one").unwrap().app_dir, Some(true));

    let mut cmd = PackageDb::new();
    assert!(cmd.parse_cmd_uids(b"package:com.cmd.a uid:10200\r\npackage:com.cmd.b uid:10300\n"));
    assert_eq!(cmd.find("com.cmd.a").unwrap().appid, 10200);
    assert_eq!(cmd.find("com.cmd.b").unwrap().appid, 10300);
    // Garbage output is rejected without partially mutating the database.
    assert!(!cmd.parse_cmd_uids(b"package:com.cmd.c uid:10400\nnot a package line\n"));
    assert!(cmd.find("com.cmd.c").is_none());
    assert!(!cmd.parse_cmd_uids(b"package:com.cmd.c\n"));
    assert!(!cmd.parse_cmd_uids(b""));
    assert!(cmd.parse_system_flags(b"package:com.cmd.a\r\npackage:com.unknown\n"));
    assert!(cmd.find("com.cmd.a").unwrap().system);
    assert!(!cmd.find("com.cmd.b").unwrap().system);
    assert!(cmd.has_system_flags());
    assert!(!PackageDb::new().has_system_flags());
    // Unrecognized system-package output is not accepted as success.
    assert!(!PackageDb::new().parse_system_flags(b"nonempty unexpected stdout\n"));
    assert!(!cmd.parse_system_flags(b"package:com.cmd.b\nnot a package line\n"));
    assert!(!cmd.find("com.cmd.b").unwrap().system);
    assert!(!cmd.parse_system_flags(b""));

    let mut empty = PackageDb::new();
    assert!(!empty.parse_packages_list(b""));
    assert!(empty.is_empty());
}

#[test]
fn guard_pushes_once_and_skips_identical_state() {
    let mut guard = Guard::default();
    let pushes = RefCell::new(Vec::new());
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
    assert_eq!(pushes.borrow().len(), 1);
    assert_eq!(pushes.borrow()[0], one);
    // Changing to empty rules pushes an empty policy.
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
fn guard_confirms_invalid_and_empty_config_before_clearing() {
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
    let reads = Cell::new(0);
    let action = guard
        .process(
            || {
                reads.set(reads.get() + 1);
                Observation::Invalid("missing".into())
            },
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
    assert_eq!(reads.get(), 2);

    // Empty scope uses the same confirmation path.
    let mut guard = Guard::default();
    let clears = Cell::new(0);
    let reads = Cell::new(0);
    let action = guard
        .process(
            || {
                reads.set(reads.get() + 1);
                Observation::Empty("empty scope".into())
            },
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
    assert_eq!(reads.get(), 2);
}

#[test]
fn guard_clears_once_per_invalid_episode_and_retries_failures() {
    let mut guard = Guard::default();
    let applies = Cell::new(0);
    let fail = Cell::new(true);
    let apply = |pairs: &[Pair]| {
        applies.set(applies.get() + 1);
        if fail.get() {
            return Err(io::Error::other("simulated failure"));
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
                || Observation::Empty("empty".into()),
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
    // Nonempty config that resolves to no pairs is a valid empty policy and
    // applies immediately without the invalid-config latch.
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
    // A new invalid episode clears again.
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

#[test]
fn guard_forgets_cached_state_after_uncertain_apply() {
    let mut guard = Guard::default();
    let external = Cell::new(0usize);
    // Initially the kernel table is empty.
    assert_eq!(
        guard
            .process(
                || Observation::Rules(Vec::new()),
                |pairs| {
                    external.set(pairs.len());
                    Ok(())
                },
                Duration::ZERO
            )
            .unwrap(),
        Action::Applied
    );
    // The next submission may have committed before the timeout was reported.
    let one = vec![Pair {
        caller: 10100,
        target: 10200,
    }];
    assert!(guard
        .process(
            || Observation::Rules(one.clone()),
            |pairs| {
                external.set(pairs.len());
                Err(io::Error::new(io::ErrorKind::TimedOut, "ack lost"))
            },
            Duration::ZERO
        )
        .is_err());
    assert_eq!(external.get(), 1);
    // Revoking must not be skipped because of the stale empty cache.
    assert_eq!(
        guard
            .process(
                || Observation::Rules(Vec::new()),
                |pairs| {
                    external.set(pairs.len());
                    Ok(())
                },
                Duration::ZERO
            )
            .unwrap(),
        Action::Applied
    );
    assert_eq!(external.get(), 0);
}

#[test]
fn guard_reconcile_reapplies_desired_state() {
    let mut guard = Guard::default();
    let one = vec![Pair {
        caller: 10100,
        target: 10200,
    }];
    let external = RefCell::new(Vec::new());
    let apply = |pairs: &[Pair]| {
        *external.borrow_mut() = pairs.to_vec();
        Ok(())
    };
    guard
        .process(
            || Observation::Rules(one.clone()),
            |p| apply(p),
            Duration::ZERO,
        )
        .unwrap();
    assert_eq!(*external.borrow(), one);
    // Simulate an external --clear changing the kernel table behind the daemon.
    external.borrow_mut().clear();
    assert!(guard.reconcile(|p| apply(p)).unwrap());
    assert_eq!(*external.borrow(), one);
    // No desired state yet -> no-op.
    let mut fresh = Guard::default();
    assert!(!fresh.reconcile(|_| panic!("unexpected apply")).unwrap());
}

#[test]
fn guard_retries_clear_after_periodic_reconcile_failure() {
    let mut guard = Guard::default();
    let writes = Cell::new(0);
    // Initial invalid config clears the table and latches the episode.
    assert_eq!(
        guard
            .process(
                || Observation::Empty("empty".into()),
                |pairs| {
                    assert!(pairs.is_empty());
                    writes.set(writes.get() + 1);
                    Ok(())
                },
                Duration::ZERO
            )
            .unwrap(),
        Action::Cleared
    );
    assert_eq!(writes.get(), 1);
    // Periodic reconcile succeeds once, then fails with an uncertain timeout.
    assert!(guard
        .reconcile(|pairs| {
            assert!(pairs.is_empty());
            writes.set(writes.get() + 1);
            Ok(())
        })
        .unwrap());
    assert_eq!(writes.get(), 2);
    assert!(guard
        .reconcile(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "ack lost")))
        .is_err());
    // The failure must release the latch so the next observation clears again.
    assert_eq!(
        guard
            .process(
                || Observation::Empty("empty".into()),
                |pairs| {
                    assert!(pairs.is_empty());
                    writes.set(writes.get() + 1);
                    Ok(())
                },
                Duration::ZERO
            )
            .unwrap(),
        Action::Cleared
    );
    assert_eq!(writes.get(), 3);
    // After that successful retry the episode is latched again.
    assert_eq!(
        guard
            .process(
                || Observation::Empty("empty".into()),
                |_| panic!("unexpected apply"),
                Duration::ZERO
            )
            .unwrap(),
        Action::Latched
    );
}

#[test]
fn once_confirms_empty_and_invalid_results_before_reloading() {
    let resolved = |apps: usize| Resolved {
        config_path: PathBuf::from("/tmp/config.json"),
        apps,
        packages: 0,
        pairs: Vec::new(),
        names: Vec::new(),
    };
    // Invalid config triggers one reload; recovered rules are returned.
    let calls = Cell::new(0);
    let recovered = confirm_once(
        Err(ResolveError::Config("missing".into())),
        Duration::ZERO,
        || {
            calls.set(calls.get() + 1);
            Ok(resolved(1))
        },
    )
    .unwrap();
    assert_eq!(calls.get(), 1);
    assert_eq!(recovered.apps, 1);

    // Empty scope triggers a reload too.
    let calls = Cell::new(0);
    let still_empty = confirm_once(Ok(resolved(0)), Duration::ZERO, || {
        calls.set(calls.get() + 1);
        Ok(resolved(0))
    })
    .unwrap();
    assert_eq!(calls.get(), 1);
    assert!(still_empty.is_empty_scope());

    // Healthy nonempty result does not reload.
    let confirmed = confirm_once(Ok(resolved(2)), Duration::ZERO, || {
        panic!("must not reload")
    })
    .unwrap();
    assert_eq!(confirmed.apps, 2);
}

#[test]
fn empty_scope_resolves_without_package_database_and_is_confirmed() {
    let fixture = Fixture::new("empty-scope");
    let root = fixture.0.join("misc");
    write_config(&root, r#"{"scope":{}}"#);
    let roots = vec![root];

    // Must not consult the package database.
    let resolved = sync::resolve_with(&roots, || panic!("packages must not be loaded")).unwrap();
    assert!(resolved.is_empty_scope());
    assert!(resolved.pairs.is_empty());
    // Even if the database is unavailable, an empty config is clearable.
    let resolved = sync::resolve_with(&roots, || Err("db down".into())).unwrap();
    assert!(resolved.is_empty_scope());

    // Through Guard: 300ms confirm, one empty-table request, no premature apply.
    let mut guard = Guard::default();
    let reads = Cell::new(0);
    let applies = Cell::new(0);
    let action = guard
        .process(
            || {
                reads.set(reads.get() + 1);
                observe_resolved(&roots, || panic!("packages must not be loaded"))
            },
            |pairs| {
                assert!(pairs.is_empty());
                applies.set(applies.get() + 1);
                Ok(())
            },
            Duration::from_millis(1),
        )
        .unwrap();
    assert_eq!(reads.get(), 2);
    assert_eq!(applies.get(), 1);
    assert_eq!(action, Action::Cleared);
}

#[test]
fn raw_config_inputs_map_to_distinct_states() {
    let fixture = Fixture::new("raw-config");
    let root = fixture.0.join("misc");
    let roots = vec![root.clone()];

    // Malformed JSON/schema variants become Invalid after confirmation.
    for bad in [
        r#"{"scope":[]}"#,
        r#"{"scope":null}"#,
        r#"{"scope":{"x":{"useWhitelist":"yes"}}}"#,
        r#"{"scope":{"x":123}}"#,
        r#"{"scope":"#,
    ] {
        write_config(&root, bad);
        let mut guard = Guard::default();
        let reads = Cell::new(0);
        let clears = Cell::new(0);
        let action = guard
            .process(
                || {
                    reads.set(reads.get() + 1);
                    observe_resolved(&roots, || panic!("packages must not be loaded"))
                },
                |pairs| {
                    assert!(pairs.is_empty());
                    clears.set(clears.get() + 1);
                    Ok(())
                },
                Duration::from_millis(1),
            )
            .unwrap();
        assert_eq!(action, Action::Cleared, "{bad}");
        assert_eq!(reads.get(), 2, "{bad}");
        assert_eq!(clears.get(), 1, "{bad}");
    }

    // Valid nonempty scope + package DB failure keeps the old table.
    write_config(
        &root,
        r#"{"scope":{"com.caller.black":{"extraAppList":["com.target.extra"]}}}"#,
    );
    let mut guard = Guard::default();
    let applies = Cell::new(0);
    assert!(guard
        .process(
            || observe_resolved(&roots, || Err("db down".into())),
            |_| {
                applies.set(applies.get() + 1);
                Ok(())
            },
            Duration::from_millis(1)
        )
        .is_err());
    assert_eq!(applies.get(), 0);

    // Valid nonempty scope that computes to zero pairs applies immediately.
    write_config(&root, r#"{"scope":{"com.caller.black":{}}}"#);
    let mut guard = Guard::default();
    let reads = Cell::new(0);
    let applies = Cell::new(0);
    let action = guard
        .process(
            || {
                reads.set(reads.get() + 1);
                observe_resolved(&roots, || Ok(sample_db()))
            },
            |pairs| {
                assert!(pairs.is_empty());
                applies.set(applies.get() + 1);
                Ok(())
            },
            Duration::from_millis(1),
        )
        .unwrap();
    assert_eq!(action, Action::Applied);
    assert_eq!(reads.get(), 1);
    assert_eq!(applies.get(), 1);
}

#[test]
fn cli_rejects_conflicting_or_unknown_modes() {
    let args =
        |items: &[&str]| -> Vec<String> { items.iter().map(|value| value.to_string()).collect() };
    assert_eq!(parse_command(&args(&[])).unwrap(), Some(Command::Once));
    assert_eq!(
        parse_command(&args(&["--once"])).unwrap(),
        Some(Command::Once)
    );
    assert_eq!(
        parse_command(&args(&["--dump"])).unwrap(),
        Some(Command::Dump)
    );
    assert_eq!(
        parse_command(&args(&["--daemon"])).unwrap(),
        Some(Command::Daemon)
    );
    assert_eq!(
        parse_command(&args(&["--clear"])).unwrap(),
        Some(Command::Clear)
    );
    assert_eq!(
        parse_command(&args(&["--resume"])).unwrap(),
        Some(Command::Resume)
    );
    assert_eq!(
        parse_command(&args(&["--arm"])).unwrap(),
        Some(Command::Arm)
    );
    assert!(parse_command(&args(&["--arm", "--once"])).is_err());
    assert!(parse_command(&args(&["--arm", "--clear"])).is_err());
    assert_eq!(
        parse_command(&args(&["--status"])).unwrap(),
        Some(Command::Status)
    );
    assert_eq!(
        parse_command(&args(&["--status-brief"])).unwrap(),
        Some(Command::StatusBrief)
    );
    assert!(parse_command(&args(&["--status", "--status-brief"])).is_err());
    assert!(parse_command(&args(&["--clear", "--status-brief"])).is_err());
    assert!(parse_command(&args(&["--once", "--dump"])).is_err());
    assert!(parse_command(&args(&["--dump", "--daemon"])).is_err());
    assert!(parse_command(&args(&["--clear", "--dump"])).is_err());
    assert!(parse_command(&args(&["--daemon", "--once"])).is_err());
    assert!(parse_command(&args(&["--clear", "--resume"])).is_err());
    assert!(parse_command(&args(&["--status", "--once"])).is_err());
    assert!(parse_command(&args(&["--bogus"])).is_err());
    assert_eq!(parse_command(&args(&["--help"])).unwrap(), None);
}

#[test]
fn state_files_requests_and_status_roundtrip() {
    let dir = Fixture::new("state");
    let paths = Paths::new(&dir.0);
    assert!(!paths.is_paused());
    paths.set_paused().unwrap();
    assert!(paths.is_paused());
    paths.clear_paused().unwrap();
    assert!(!paths.is_paused());
    paths.clear_paused().unwrap();

    let now = state::now_ms();
    let req_path = paths.request_for("req-1");
    state::write_atomic(
        &req_path,
        &state::render_request("req-1", RequestCommand::Clear, now),
    )
    .unwrap();
    let text = fs::read_to_string(&req_path).unwrap();
    let request = state::parse_request(&text).unwrap();
    assert_eq!(request.id, "req-1");
    assert_eq!(request.command, RequestCommand::Clear);
    assert_eq!(request.submitted_ms, now);
    assert!(state::request_is_fresh(&request, now + 1_000));
    assert!(!state::request_is_fresh(
        &request,
        now + state::REQUEST_MAX_AGE_MS + 1
    ));
    // Future timestamps beyond clock skew are rejected.
    assert!(!state::request_is_fresh(
        &request,
        now.saturating_sub(10_000)
    ));
    assert!(state::parse_request("id\nbogus\n1\n").is_none());
    assert!(state::parse_request("\nclear\n1\n").is_none());
    assert!(state::parse_request("id\nclear\n").is_none());
    assert!(state::parse_request("").is_none());

    let arm_path = paths.request_for("req-arm");
    state::write_atomic(
        &arm_path,
        &state::render_request("req-arm", RequestCommand::Arm, now),
    )
    .unwrap();
    let arm_request = state::parse_request(&fs::read_to_string(&arm_path).unwrap()).unwrap();
    assert_eq!(arm_request.command, RequestCommand::Arm);
    assert_eq!(RequestCommand::Arm.as_str(), "arm");
    fs::remove_file(&arm_path).unwrap();

    // Concurrent requests live in separate per-id files and do not overwrite.
    let second_path = paths.request_for("req-2");
    state::write_atomic(
        &second_path,
        &state::render_request("req-2", RequestCommand::Once, now),
    )
    .unwrap();
    let pending = paths.pending_requests();
    assert_eq!(pending.len(), 2);
    assert!(pending.contains(&req_path));
    assert!(pending.contains(&second_path));

    state::write_result(&paths, "req-1", true, "policy cleared\nmulti").unwrap();
    let text = fs::read_to_string(paths.result_for("req-1")).unwrap();
    let (id, ok, message) = state::parse_result(&text).unwrap();
    assert_eq!(id, "req-1");
    assert!(ok);
    assert_eq!(message, "policy cleared multi");
    state::write_result(&paths, "req-2", false, "boom").unwrap();
    let text = fs::read_to_string(paths.result_for("req-2")).unwrap();
    let (id, ok, message) = state::parse_result(&text).unwrap();
    assert_eq!(id, "req-2");
    assert!(!ok);
    assert_eq!(message, "boom");
    assert_eq!(paths.pending_results().len(), 2);

    let status = Status {
        pid: 42,
        paused: true,
        updated: 123,
        action: "paused".into(),
        message: "manual=clear".into(),
        config_path: "/x/config.json".into(),
        config_missing: false,
        apps: 3,
        pairs: 7,
        name_sync: state::NameSync::Ok,
    };
    status.write(&paths).unwrap();
    let parsed = Status::read(&paths).unwrap();
    assert_eq!(parsed, status);
}

#[test]
fn brief_status_keeps_live_observations_and_last_record_separate() {
    let fixture = Fixture::new("brief");
    let paths = Paths::new(&fixture.0);
    let empty = brief_status(&paths, None);
    assert_eq!(
        empty,
        "daemon_running=0\ndaemon_pid=0\npaused=0\nkernel_available=0\nname_sync=ok\nlast_action=none\n"
    );
    assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 0);

    let mut status = Status {
        action: "applied".into(),
        config_path: "/unavailable/config.json".into(),
        updated: 1234,
        apps: 4,
        pairs: 99,
        ..Status::default()
    };
    status.write(&paths).unwrap();
    paths.set_paused().unwrap();
    let old = fs::read(paths.status()).unwrap();
    let out = brief_status(
        &paths,
        Some(netlink::PolicyState {
            generation: 7,
            count: 0,
            zwc: netlink::ZwcState {
                mode: netlink::ZwcMode::Raw,
                layout_ready: true,
            },
            abi: Default::default(),
            version_code: 0,
            state_version: 0,
        }),
    );
    assert!(out.contains("paused=1\nkernel_available=1\nkernel_generation=7\nkernel_pairs=0\nzwc_mode=raw\nzwc_layout=1\nkernel_version=unknown\n"));
    assert!(
        out.contains("last_action=applied\nlast_update_unix=1234\nlast_apps=4\nlast_pairs=99\n")
    );
    assert!(!out.contains("config.json"));
    assert_eq!(fs::read(paths.status()).unwrap(), old);
    assert!(paths.is_paused());

    status.action = "error".into();
    status.message = "error=42\nlast_pairs=123".into();
    status.write(&paths).unwrap();
    let error = brief_status(&paths, None);
    assert!(!error.contains("\nlast_pairs=") && !error.contains("\nkernel_pairs="));
    assert!(error.contains("last_message=error=42 last_pairs=123\n"));

    for (missing, file, reason) in [
        (true, "", "missing"),
        (false, "", "invalid"),
        (false, "config.json", "empty"),
    ] {
        status.action = "latched".into();
        status.config_missing = missing;
        status.config_path = file.into();
        status.write(&paths).unwrap();
        let out = brief_status(&paths, None);
        assert!(out.contains(&format!("last_clear_reason={reason}\n")));
        assert!(!out.contains("last_apps="));
    }
}

#[test]
fn brief_status_reports_name_sync_state() {
    let fixture = Fixture::new("brief-names");
    let paths = Paths::new(&fixture.0);
    let mut status = Status {
        action: "applied".into(),
        config_path: "config.json".into(),
        apps: 1,
        pairs: 1,
        updated: 5,
        ..Status::default()
    };
    for (sync, text) in [
        (state::NameSync::Degraded, "name_sync=degraded\n"),
        (state::NameSync::Unsupported, "name_sync=unsupported\n"),
        (state::NameSync::Ok, "name_sync=ok\n"),
    ] {
        status.name_sync = sync;
        status.write(&paths).unwrap();
        assert!(brief_status(&paths, None).contains(text));
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn legacy_card_preserves_metadata_and_respects_disable_and_remove() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let fixture = Fixture::new("manager-card");
    let helper = fixture.0.join("status.sh");
    let prop = fixture.0.join("module.prop");
    fs::write(&helper, include_str!("../../module/status.sh")).unwrap();
    let original = "id=fgetpriority-next\nversionCode=42\ndescription=default\nupdateJson=https://example.org/v?a=1&b=2\n";
    fs::write(&prop, original).unwrap();
    let publish = |description: &str| {
        std::process::Command::new("sh")
            .arg(&helper)
            .arg("--write-prop")
            .arg(description)
            .status()
            .unwrap()
            .success()
    };
    let text = "[✅内核 · ✅同步] HMA-OSS | 6 个应用 · 187 对规则";
    assert!(publish(text));
    let expected = original.replace("default", text);
    assert_eq!(fs::read_to_string(&prop).unwrap(), expected);
    assert_eq!(
        fs::metadata(&prop).unwrap().permissions().mode() & 0o777,
        0o644
    );
    assert!(!publish("invalid\nversionCode=0"));
    assert!(!publish("invalid\rversionCode=0"));
    for marker in ["disable", "remove"] {
        let path = fixture.0.join(marker);
        fs::write(&path, "").unwrap();
        assert!(!publish("ignored"));
        fs::remove_file(path).unwrap();
    }
    let target = fixture.0.join("saved.prop");
    fs::rename(&prop, &target).unwrap();
    symlink(&target, &prop).unwrap();
    assert!(!publish("ignored"));
    assert_eq!(fs::read_to_string(target).unwrap(), expected);
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn legacy_card_normalizes_line_endings_and_restores_only_its_description() {
    let fixture = Fixture::new("legacy-description");
    let helper = fixture.0.join("status.sh");
    let prop = fixture.0.join("module.prop");
    let backup = fixture.0.join(".fgp-description");
    fs::write(&helper, include_str!("../../module/status.sh")).unwrap();
    let publish = |value: &str| {
        assert!(std::process::Command::new("sh")
            .arg(&helper)
            .arg("--write-prop")
            .arg(value)
            .status()
            .unwrap()
            .success());
    };
    let restore = || {
        assert!(std::process::Command::new("sh")
            .arg(&helper)
            .arg("--restore-prop")
            .status()
            .unwrap()
            .success());
    };
    let base =
        "id=fgetpriority-next\nversionCode=10\ndescription=default = yes\nupdateJson=first\n";
    let card = "[✅Kernel · ✅Sync] HMA-OSS | 1 app · 2 pairs";
    for input in [
        base.replace('\n', "\r\n"),
        base.replacen('\n', "\r\n", 1),
        base.trim_end().into(),
    ] {
        fs::write(&prop, input).unwrap();
        publish(card);
        assert_eq!(fs::read_to_string(&backup).unwrap(), "10\ndefault = yes\n");
        let shown = base.replace("default = yes", card);
        assert_eq!(fs::read_to_string(&prop).unwrap(), shown);
        fs::write(&prop, shown.replace("first", "second")).unwrap();
        fs::write(fixture.0.join("disable"), "").unwrap();
        restore();
        assert_eq!(
            fs::read_to_string(&prop).unwrap(),
            base.replace("first", "second")
        );
        fs::remove_file(fixture.0.join("disable")).unwrap();
        for changed in [
            shown.replace("Code=10", "Code=11"),
            shown.replace(card, "edited"),
        ] {
            fs::write(&prop, &changed).unwrap();
            restore();
            assert_eq!(fs::read_to_string(&prop).unwrap(), changed);
        }
        fs::remove_file(&backup).unwrap();
    }
}

#[test]
fn once_refuses_when_paused_without_daemon() {
    let dir = Fixture::new("once-paused");
    let paths = Paths::new(&dir.0);
    paths.set_paused().unwrap();
    // No daemon is running and no kernel access is needed: the persistent
    // pause marker alone must reject --once before any direct apply path.
    assert_eq!(
        command_write(&paths, RequestCommand::Once),
        ExitCode::FAILURE
    );
    assert!(paths.pending_requests().is_empty());
}

#[test]
fn direct_writer_waits_and_rechecks_pause_under_lock() {
    use std::sync::mpsc::{channel, RecvTimeoutError};

    let dir = Fixture::new("writer-lock");
    let paths = Paths::new(&dir.0);
    let control::Writer::Direct(lock) = control::writer(&paths).unwrap() else {
        panic!("unexpected daemon");
    };
    let other = paths.clone();
    let (ready, started) = channel();
    let (done, exit) = channel();
    let worker = thread::spawn(move || {
        ready.send(()).unwrap();
        done.send(command_write(&other, RequestCommand::Once))
            .unwrap();
    });
    started.recv().unwrap();
    assert_eq!(
        exit.recv_timeout(Duration::from_millis(100)),
        Err(RecvTimeoutError::Timeout)
    );
    paths.set_paused().unwrap();
    drop(lock);
    assert_eq!(
        exit.recv_timeout(Duration::from_secs(2)).unwrap(),
        ExitCode::FAILURE
    );
    worker.join().unwrap();
    assert!(paths.pending_requests().is_empty());
}

#[test]
fn lock_open_failure_never_falls_through_to_direct_writes() {
    let dir = Fixture::new("no-lock");
    let paths = Paths::new(&dir.0);
    fs::create_dir(paths.lock()).unwrap();
    assert_eq!(
        command_write(&paths, RequestCommand::Clear),
        ExitCode::FAILURE
    );
    assert!(!paths.is_paused());
}

#[test]
fn static_presets_are_well_formed_package_names() {
    for (name, packages) in crate::presets::STATIC_PRESETS {
        for pkg in *packages {
            assert!(!pkg.is_empty(), "{name}");
            assert!(!pkg.chars().any(char::is_whitespace), "{name}: {pkg:?}");
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod device {
    use super::*;
    use crate::watch::{Wake, Watcher};
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    use std::time::Instant;

    const DEADLINE: Duration = Duration::from_secs(2);

    fn pick_app_pair() -> (String, String) {
        let db = crate::packages::load().expect("package database");
        // Pick any two distinct in-range app packages on this device.
        for caller in db.entries() {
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
                    return (caller.name.clone(), target.name.clone());
                }
            }
        }
        panic!("at least two app packages");
    }

    fn scope_doc(caller: &str, target: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "scope": {caller: {"extraAppList": [target]}}
        }))
        .unwrap()
    }

    #[test]
    fn inotify_filters_unrelated_events_and_handles_replacement() {
        let dir = Fixture::new("watch");
        let root = dir.0.join("misc");
        let config_dir = root.join("hide_my_applist_test");
        fs::create_dir_all(&config_dir).unwrap();
        let config = config_dir.join("config.json");
        let other_in_root = root.join("other_dir");
        let new_config_dir = root.join("hide_my_applist_new");
        let other_in_dir = config_dir.join("unrelated.json");
        let watcher = Watcher::new(&[config_dir.clone()]).unwrap();
        assert!(watcher.errors().is_empty());

        // Root-directory churn is not watched at all; only config dirs are.
        // Unrelated changes inside a config dir must also be filtered.
        fs::create_dir(&other_in_root).unwrap();
        fs::create_dir(&new_config_dir).unwrap();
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
    fn inotify_file_watch_reports_write_and_replacement() {
        let dir = Fixture::new("watch-file");
        let file = dir.0.join("packages.list");
        fs::write(&file, b"com.a 10001\n").unwrap();
        let temp = dir.0.join("packages.list.tmp");
        let watcher = Watcher::with_files(&[], &[file.clone()]).unwrap();
        assert!(watcher.errors().is_empty());

        // Unrelated files in the same directory are not watched.
        fs::write(dir.0.join("other"), b"x").unwrap();
        assert_eq!(
            watcher.wait(Duration::from_millis(80)).unwrap(),
            Wake::Timeout
        );

        // Completed in-place rewrite.
        fs::write(&file, b"com.b 10002\n").unwrap();
        assert_eq!(watcher.wait(DEADLINE).unwrap(), Wake::Changed);

        // Atomic replacement via rename over the watched inode.
        fs::write(&temp, b"com.c 10003\n").unwrap();
        fs::rename(&temp, &file).unwrap();
        assert_eq!(watcher.wait(DEADLINE).unwrap(), Wake::Reattach);
    }

    #[test]
    fn missing_watch_paths_are_reported() {
        let dir = Fixture::new("watch-errors");
        let missing = dir.0.join("does-not-exist");
        let watcher = Watcher::new(&[missing]).unwrap();
        assert!(!watcher.errors().is_empty());
    }

    #[test]
    fn inotify_reports_reattach_when_watched_directory_disappears() {
        let dir = Fixture::new("reattach");
        let watched = dir.0.join("hide_my_applist_dir");
        fs::create_dir(&watched).unwrap();
        let watcher = Watcher::new(&[watched.clone()]).unwrap();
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
            let watcher = Watcher::new(&[config_dir.clone()]).unwrap();
            drop(watcher);
        }
        let before = fd_count();
        for _ in 0..500 {
            let watcher = Watcher::new(&[config_dir.clone()]).unwrap();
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
            let rules = hma::parse_value(&value, None).unwrap();
            let pairs = policy::build(&rules, &db).unwrap();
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

    #[cfg(target_os = "android")]
    #[test]
    fn daemon_loop_applies_clears_on_invalid_and_recovers() {
        use crate::daemon;
        let dir = Fixture::new("daemon");
        let root = dir.0.join("misc");
        let config_dir = root.join("hide_my_applist_test");
        fs::create_dir_all(&config_dir).unwrap();
        let module_dir = dir.0.join("module");
        fs::create_dir_all(&module_dir).unwrap();
        let paths = Paths::new(module_dir);
        let config_path = config_dir.join("config.json");
        let (caller, target) = pick_app_pair();
        let doc = scope_doc(&caller, &target);
        fs::write(&config_path, &doc).unwrap();

        let (tx, rx) = std::sync::mpsc::channel::<Vec<Pair>>();
        let roots = vec![root.clone()];
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let paths_thread = paths.clone();
        let handle = std::thread::spawn(move || {
            daemon::run_loop_for_test(&roots, &paths_thread, &stop_thread, move |pairs| {
                tx.send(pairs.to_vec())
                    .map_err(|_| std::io::Error::other("channel closed"))?;
                Ok(())
            })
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

        // An explicitly empty scope also clears after confirmation.
        fs::write(&config_path, r#"{"scope":{}}"#).unwrap();
        let emptied = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("empty scope clear");
        assert!(emptied.is_empty());
        fs::write(&config_path, &doc).unwrap();
        let after_empty = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("apply after empty scope");
        assert_eq!(after_empty, first);

        // Removing the whole config directory also clears. Root directories
        // are no longer watched, so a recreated directory is picked up by the
        // periodic stamp check rather than an inotify event.
        fs::remove_dir_all(&config_dir).unwrap();
        let cleared_again = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("second clear apply");
        assert!(cleared_again.is_empty());
        fs::create_dir_all(&config_dir).unwrap();
        fs::write(&config_path, &doc).unwrap();

        let send = |id: &str, command: RequestCommand| {
            state::write_atomic(
                &paths.request_for(id),
                &state::render_request(id, command, state::now_ms()),
            )
            .unwrap();
        };
        let wait_reply = |id: &str| -> (bool, String) {
            let deadline = Instant::now() + Duration::from_secs(5);
            let result_path = paths.result_for(id);
            loop {
                if let Ok(text) = fs::read_to_string(&result_path) {
                    if let Some((reply_id, ok, message)) = state::parse_result(&text) {
                        if reply_id == id {
                            let _ = fs::remove_file(&result_path);
                            return (ok, message);
                        }
                    }
                }
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for reply {id}"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        };

        // Control request: clear pauses management and keeps the table empty.
        send("c1", RequestCommand::Clear);
        let cleared_req = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("clear request apply");
        assert!(cleared_req.is_empty());
        let (ok, message) = wait_reply("c1");
        assert!(ok, "{message}");
        assert!(paths.is_paused());
        let status = Status::read(&paths).expect("status file");
        assert!(status.paused);
        assert_eq!(status.action, "paused");
        assert_eq!((status.apps, status.pairs), (0, 0));
        assert!(status.config_path.is_empty());

        // Config changes while paused are ignored.
        fs::write(&config_path, r#"{"scope":{}}"#).unwrap();
        assert!(rx.recv_timeout(Duration::from_millis(800)).is_err());

        // Concurrent requests each get their own reply: a queued once is
        // rejected while clear still succeeds.
        let batch_now = state::now_ms();
        state::write_atomic(
            &paths.request_for("c2"),
            &state::render_request("c2", RequestCommand::Clear, batch_now),
        )
        .unwrap();
        state::write_atomic(
            &paths.request_for("o1"),
            &state::render_request("o1", RequestCommand::Once, batch_now + 1),
        )
        .unwrap();
        let cleared_again_req = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("concurrent clear apply");
        assert!(cleared_again_req.is_empty());
        let (ok, message) = wait_reply("c2");
        assert!(ok, "{message}");
        let (ok, message) = wait_reply("o1");
        assert!(!ok);
        assert!(message.contains("paused"), "{message}");

        // One-shot sync is rejected while paused.
        send("o1b", RequestCommand::Once);
        let (ok, message) = wait_reply("o1b");
        assert!(!ok);
        assert!(message.contains("paused"), "{message}");

        // Resume applies the current config again and clears the pause marker.
        fs::write(&config_path, &doc).unwrap();
        send("r1", RequestCommand::Resume);
        let resumed = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("resume apply");
        assert_eq!(resumed, first);
        let (ok, message) = wait_reply("r1");
        assert!(ok, "{message}");
        assert!(!paths.is_paused());

        // Sync request while running replies success even when unchanged.
        send("o2", RequestCommand::Once);
        let (ok, message) = wait_reply("o2");
        assert!(ok, "{message}");
        assert!(rx.recv_timeout(Duration::from_millis(200)).is_err());

        // Two concurrent once requests both receive replies after one sync.
        send("o3", RequestCommand::Once);
        send("o4", RequestCommand::Once);
        let (ok, message) = wait_reply("o3");
        assert!(ok, "{message}");
        let (ok, message) = wait_reply("o4");
        assert!(ok, "{message}");

        // A stale request (older than the freshness window) is ignored.
        state::write_atomic(
            &paths.request_for("old"),
            &state::render_request(
                "old",
                RequestCommand::Resume,
                state::now_ms().saturating_sub(state::REQUEST_MAX_AGE_MS + 5_000),
            ),
        )
        .unwrap();
        assert!(rx.recv_timeout(Duration::from_millis(400)).is_err());
        assert!(!paths.result_for("old").exists());

        // The loop stops via its own flag without process-wide signals.
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let started = Instant::now();
        handle.join().unwrap().unwrap();
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn daemon_starts_paused_from_marker_and_clears() {
        use crate::daemon;
        let dir = Fixture::new("paused-start");
        let root = dir.0.join("misc");
        fs::create_dir_all(&root).unwrap();
        let module_dir = dir.0.join("module");
        fs::create_dir_all(&module_dir).unwrap();
        let paths = Paths::new(module_dir);
        paths.set_paused().unwrap();
        // A resume request left behind by an earlier daemon instance must not
        // be replayed when the daemon starts.
        state::write_atomic(
            &paths.request_for("stale"),
            &state::render_request("stale", RequestCommand::Resume, state::now_ms()),
        )
        .unwrap();
        let (tx, rx) = std::sync::mpsc::channel::<Vec<Pair>>();
        let roots = vec![root];
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let paths_thread = paths.clone();
        let handle = std::thread::spawn(move || {
            daemon::run_loop_for_test(&roots, &paths_thread, &stop_thread, move |pairs| {
                tx.send(pairs.to_vec())
                    .map_err(|_| std::io::Error::other("closed"))?;
                Ok(())
            })
        });
        let cleared = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("paused startup clear");
        assert!(cleared.is_empty());
        assert!(paths.is_paused());
        let status = Status::read(&paths).expect("status file");
        assert!(status.paused);
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        handle.join().unwrap().unwrap();
    }

    #[test]
    fn daemon_uses_kernel_state_generation_to_skip_rewrite_and_repair_drift() {
        use crate::daemon;
        use crate::netlink::PolicyState;
        use std::sync::Mutex;
        let dir = Fixture::new("generation");
        let root = dir.0.join("misc");
        let config_dir = root.join("hide_my_applist_test");
        fs::create_dir_all(&config_dir).unwrap();
        fs::write(config_dir.join("config.json"), r#"{"scope":{}}"#).unwrap();
        let module_dir = dir.0.join("module");
        fs::create_dir_all(&module_dir).unwrap();
        let paths = Paths::new(module_dir);
        let kernel = Arc::new(Mutex::new(PolicyState {
            generation: 0,
            count: 0,
            zwc: Default::default(),
            abi: Default::default(),
            version_code: 0,
            state_version: 0,
        }));
        let (tx, rx) = std::sync::mpsc::channel::<Vec<Pair>>();
        let stop = Arc::new(AtomicBool::new(false));
        let roots = vec![root];
        let paths_thread = paths.clone();
        let stop_thread = stop.clone();
        let kernel_apply = kernel.clone();
        let kernel_query = kernel.clone();
        let handle = std::thread::spawn(move || {
            daemon::run_loop_for_test_with_query(
                &roots,
                &paths_thread,
                &stop_thread,
                move |pairs| {
                    let mut state = kernel_apply.lock().unwrap();
                    state.generation += 1;
                    state.count = pairs.len() as u32;
                    tx.send(pairs.to_vec())
                        .map_err(|_| io::Error::other("closed"))?;
                    Ok(())
                },
                move || Ok(*kernel_query.lock().unwrap()),
                Duration::from_millis(200),
            )
        });

        // Initial empty-scope clear writes generation 1 with count 0.
        let first = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("initial clear");
        assert!(first.is_empty());
        assert_eq!(
            *kernel.lock().unwrap(),
            PolicyState {
                generation: 1,
                count: 0,
                zwc: Default::default(),
                abi: Default::default(),
                version_code: 0,
                state_version: 0,
            }
        );
        // Multiple periods pass without a rewrite while state is unchanged.
        assert!(rx.recv_timeout(Duration::from_millis(700)).is_err());
        assert_eq!(
            *kernel.lock().unwrap(),
            PolicyState {
                generation: 1,
                count: 0,
                zwc: Default::default(),
                abi: Default::default(),
                version_code: 0,
                state_version: 0,
            }
        );
        // Simulate an external commit: generation and count both change.
        *kernel.lock().unwrap() = PolicyState {
            generation: 2,
            count: 5,
            zwc: Default::default(),
            abi: Default::default(),
            version_code: 0,
            state_version: 0,
        };
        let repaired = rx
            .recv_timeout(Duration::from_secs(3))
            .expect("drift repair");
        assert!(repaired.is_empty());
        assert_eq!(
            *kernel.lock().unwrap(),
            PolicyState {
                generation: 3,
                count: 0,
                zwc: Default::default(),
                abi: Default::default(),
                version_code: 0,
                state_version: 0,
            }
        );

        // Enter paused state, then simulate an external write during pause.
        state::write_atomic(
            &paths.request_for("pc1"),
            &state::render_request("pc1", RequestCommand::Clear, state::now_ms()),
        )
        .unwrap();
        let paused_clear = rx
            .recv_timeout(Duration::from_secs(3))
            .expect("pause clear");
        assert!(paused_clear.is_empty());
        assert!(paths.is_paused());
        let current = *kernel.lock().unwrap();
        *kernel.lock().unwrap() = PolicyState {
            generation: current.generation + 1,
            count: 3,
            zwc: Default::default(),
            abi: Default::default(),
            version_code: 0,
            state_version: 0,
        };
        let paused_repair = rx
            .recv_timeout(Duration::from_secs(3))
            .expect("paused drift repair");
        assert!(paused_repair.is_empty());
        assert_eq!(kernel.lock().unwrap().count, 0);

        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        handle.join().unwrap().unwrap();
    }

    #[test]
    fn package_cache_reuses_database_until_packages_list_changes() {
        use crate::daemon::PackageCache;
        let dir = Fixture::new("pkg-cache");
        let file = dir.0.join("packages.list");
        fs::write(&file, b"com.a 10001\n").unwrap();
        let mut cache = PackageCache::default();
        let calls = Cell::new(0);
        let make_db = || {
            let mut db = PackageDb::new();
            db.add("com.a", 10001);
            db
        };
        let first = cache
            .load_with(config::file_stamp(&file), || {
                calls.set(calls.get() + 1);
                Ok(make_db())
            })
            .unwrap();
        assert_eq!(calls.get(), 1);
        // Same stamp -> cached handle, loader is not called and no deep clone.
        let second = cache
            .load_with(config::file_stamp(&file), || {
                calls.set(calls.get() + 1);
                Err("must not reload".into())
            })
            .unwrap();
        assert_eq!(calls.get(), 1);
        assert!(Rc::ptr_eq(&first, &second));
        assert_eq!(second.borrow().entries(), first.borrow().entries());

        // Changed packages.list -> reload.
        fs::write(&file, b"com.a 10001\ncom.b 10002\n").unwrap();
        let third = cache
            .load_with(config::file_stamp(&file), || {
                calls.set(calls.get() + 1);
                let mut db = make_db();
                db.add("com.b", 10002);
                Ok(db)
            })
            .unwrap();
        assert_eq!(calls.get(), 2);
        assert_eq!(third.borrow().len(), 2);

        // No stamp (missing/unreadable file) is never cached.
        let _ = cache
            .load_with(None, || {
                calls.set(calls.get() + 1);
                Ok(make_db())
            })
            .unwrap();
        let _ = cache
            .load_with(None, || {
                calls.set(calls.get() + 1);
                Ok(make_db())
            })
            .unwrap();
        assert_eq!(calls.get(), 4);
    }

    #[test]
    fn wait_returns_promptly_with_no_events() {
        let dir = Fixture::new("timeout");
        let watched = dir.0.join("hide_my_applist_idle");
        fs::create_dir_all(&watched).unwrap();
        let watcher = Watcher::new(&[watched]).unwrap();
        let start = Instant::now();
        assert_eq!(
            watcher.wait(Duration::from_millis(120)).unwrap(),
            Wake::Timeout
        );
        let elapsed = start.elapsed();
        assert!(elapsed >= Duration::from_millis(100));
        assert!(elapsed < Duration::from_secs(1));
    }

    #[cfg(target_os = "android")]
    #[test]
    fn daemon_periodic_check_detects_new_config_dir() {
        use crate::daemon;
        use crate::netlink::PolicyState;
        use std::sync::Mutex;
        let dir = Fixture::new("new-dir");
        let root = dir.0.join("misc");
        fs::create_dir_all(&root).unwrap();
        let module_dir = dir.0.join("module");
        fs::create_dir_all(&module_dir).unwrap();
        let paths = Paths::new(module_dir);
        let (caller, target) = pick_app_pair();
        let doc = scope_doc(&caller, &target);

        let kernel = Arc::new(Mutex::new(PolicyState {
            generation: 0,
            count: 0,
            zwc: Default::default(),
            abi: Default::default(),
            version_code: 0,
            state_version: 0,
        }));
        let (tx, rx) = std::sync::mpsc::channel::<Vec<Pair>>();
        let stop = Arc::new(AtomicBool::new(false));
        let roots = vec![root.clone()];
        let paths_thread = paths.clone();
        let stop_thread = stop.clone();
        let kernel_apply = kernel.clone();
        let handle = std::thread::spawn(move || {
            daemon::run_loop_for_test_with_query(
                &roots,
                &paths_thread,
                &stop_thread,
                move |pairs| {
                    let mut state = kernel_apply.lock().unwrap();
                    state.generation += 1;
                    state.count = pairs.len() as u32;
                    tx.send(pairs.to_vec())
                        .map_err(|_| io::Error::other("closed"))?;
                    Ok(())
                },
                move || Ok(*kernel.lock().unwrap()),
                Duration::from_millis(300),
            )
        });

        // No config directory yet: startup applies an empty table.
        let initial = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("initial clear");
        assert!(initial.is_empty());

        // A new HMA config directory is discovered by the periodic stamp
        // check without any root-directory inotify watch.
        let config_dir = root.join("hide_my_applist_new");
        fs::create_dir_all(&config_dir).unwrap();
        fs::write(config_dir.join("config.json"), &doc).unwrap();
        let applied = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("periodic discovery apply");
        assert_eq!(applied.len(), 1);

        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        handle.join().unwrap().unwrap();
    }

    #[cfg(target_os = "android")]
    #[test]
    fn package_loader_skips_system_flags_until_needed() {
        let mut db = crate::packages::load_for(false).expect("package list");
        assert!(db.len() > 0);
        assert!(!db.has_system_flags());
        assert!(db.load_system_flags());
        assert!(db.has_system_flags());
    }

    #[test]
    fn transient_query_failure_retries_without_policy_rewrite() {
        use crate::daemon;
        use crate::netlink::PolicyState;
        use std::sync::atomic::AtomicUsize;
        use std::sync::Mutex;

        let dir = Fixture::new("query-retry");
        let root = dir.0.join("misc");
        let config_dir = root.join("hide_my_applist_test");
        fs::create_dir_all(&config_dir).unwrap();
        fs::write(config_dir.join("config.json"), r#"{"scope":{}}"#).unwrap();
        let module_dir = dir.0.join("module");
        fs::create_dir_all(&module_dir).unwrap();
        let paths = Paths::new(module_dir);
        let kernel = Arc::new(Mutex::new(PolicyState {
            generation: 0,
            count: 0,
            zwc: Default::default(),
            abi: Default::default(),
            version_code: 0,
            state_version: 0,
        }));
        let queries = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = std::sync::mpsc::channel::<Vec<Pair>>();
        let stop = Arc::new(AtomicBool::new(false));
        let roots = vec![root];
        let paths_thread = paths.clone();
        let stop_thread = stop.clone();
        let kernel_apply = kernel.clone();
        let kernel_query = kernel.clone();
        let query_count = queries.clone();
        let handle = std::thread::spawn(move || {
            daemon::run_loop_for_test_with_query(
                &roots,
                &paths_thread,
                &stop_thread,
                move |pairs| {
                    let mut state = kernel_apply.lock().unwrap();
                    state.generation += 1;
                    state.count = pairs.len() as u32;
                    tx.send(pairs.to_vec())
                        .map_err(|_| io::Error::other("closed"))?;
                    Ok(())
                },
                move || {
                    let call = query_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                    if call == 2 {
                        return Err(io::Error::other("transient state query failure"));
                    }
                    Ok(*kernel_query.lock().unwrap())
                },
                Duration::from_millis(250),
            )
        });

        let initial = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("initial clear");
        assert!(initial.is_empty());
        assert_eq!(kernel.lock().unwrap().generation, 1);

        // The second query fails once.  The daemon must retry the query on
        // its short retry interval instead of re-uploading the empty policy.
        std::thread::sleep(Duration::from_millis(700));
        assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
        assert_eq!(kernel.lock().unwrap().generation, 1);
        assert!(queries.load(std::sync::atomic::Ordering::SeqCst) >= 3);

        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        handle.join().unwrap().unwrap();
    }

    #[test]
    fn transient_query_after_clear_adopts_state_without_rewrite() {
        use crate::daemon;
        use crate::netlink::PolicyState;
        use std::sync::atomic::AtomicBool as Flag;
        use std::sync::Mutex;

        let dir = Fixture::new("query-uncertain");
        let root = dir.0.join("misc");
        let config_dir = root.join("hide_my_applist_test");
        fs::create_dir_all(&config_dir).unwrap();
        fs::write(config_dir.join("config.json"), r#"{"scope":{}}"#).unwrap();
        let module_dir = dir.0.join("module");
        fs::create_dir_all(&module_dir).unwrap();
        let paths = Paths::new(module_dir);
        let kernel = Arc::new(Mutex::new(PolicyState {
            generation: 0,
            count: 0,
            zwc: Default::default(),
            abi: Default::default(),
            version_code: 0,
            state_version: 0,
        }));
        let fail_next = Arc::new(Flag::new(false));
        let (tx, rx) = std::sync::mpsc::channel::<Vec<Pair>>();
        let stop = Arc::new(AtomicBool::new(false));
        let roots = vec![root];
        let paths_thread = paths.clone();
        let stop_thread = stop.clone();
        let kernel_apply = kernel.clone();
        let kernel_query = kernel.clone();
        let fail_query = fail_next.clone();
        let handle = std::thread::spawn(move || {
            daemon::run_loop_for_test_with_query(
                &roots,
                &paths_thread,
                &stop_thread,
                move |pairs| {
                    let mut state = kernel_apply.lock().unwrap();
                    state.generation += 1;
                    state.count = pairs.len() as u32;
                    tx.send(pairs.to_vec())
                        .map_err(|_| io::Error::other("closed"))?;
                    Ok(())
                },
                move || {
                    if fail_query.swap(false, std::sync::atomic::Ordering::SeqCst) {
                        return Err(io::Error::other("transient state query failure"));
                    }
                    Ok(*kernel_query.lock().unwrap())
                },
                Duration::from_millis(300),
            )
        });

        let initial = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("initial clear");
        assert!(initial.is_empty());
        assert_eq!(kernel.lock().unwrap().generation, 1);

        fail_next.store(true, std::sync::atomic::Ordering::SeqCst);
        state::write_atomic(
            &paths.request_for("c1"),
            &state::render_request("c1", RequestCommand::Clear, state::now_ms()),
        )
        .unwrap();
        let cleared = rx
            .recv_timeout(Duration::from_secs(3))
            .expect("clear request apply");
        assert!(cleared.is_empty());
        assert_eq!(kernel.lock().unwrap().generation, 2);

        // The follow-up state query failed once; the next retry should adopt
        // the observed state instead of rewriting the same table again.
        std::thread::sleep(Duration::from_millis(700));
        assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
        assert_eq!(kernel.lock().unwrap().generation, 2);

        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        handle.join().unwrap().unwrap();
    }
}
