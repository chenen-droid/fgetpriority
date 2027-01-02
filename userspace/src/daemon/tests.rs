// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use std::cell::{Cell, RefCell};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "fgp-daemon-test-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn idle_period_doubles_up_to_max() {
    let base = Duration::from_secs(30);
    let max = Duration::from_secs(120);
    assert_eq!(next_idle_period(base, base, max), Duration::from_secs(60));
    assert_eq!(
        next_idle_period(Duration::from_secs(60), base, max),
        max
    );
    assert_eq!(next_idle_period(max, base, max), max);
    // Never shrink below the base interval and never exceed max.
    assert_eq!(
        next_idle_period(Duration::from_secs(1), base, max),
        base
    );
    assert_eq!(next_idle_period(max, base, base), base);
}

#[test]
fn wake_queued_before_wait() {
    // Keep the test runner's process-wide signal handlers untouched.
    const CHILD: &str = "FGP_TEST_WAKE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "daemon::tests::wake_queued_before_wait",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "{}",
            String::from_utf8_lossy(&child.stderr)
        );
        assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed"));
        return;
    }

    let signals = install_signals().unwrap();
    let watcher = Watcher::new(&[]).unwrap();
    for wait in [Some(&watcher), None] {
        // Deliver to this test thread while it is busy, before ppoll.
        assert_eq!(unsafe { libc::raise(libc::SIGUSR1) }, 0);
        let result = Watcher::wait_for(wait, Duration::from_secs(2), Some(&signals.waiting));
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert_eq!(
            Watcher::wait_for(wait, Duration::from_millis(2), Some(&signals.waiting)).unwrap(),
            Wake::Timeout
        );
    }
}

fn resolved(name: Option<&str>) -> sync::Resolved {
    let mut result = sync::Resolved {
        config_path: "config.json".into(),
        apps: 0,
        packages: 0,
        pairs: vec![],
        names: vec![],
    };
    if let Some(name) = name {
        result.apps = 1;
        result.packages = 2;
        result.pairs.push(Pair {
            caller: 10001,
            target: 10002,
        });
        result.names.push(NameEntry {
            appid: 10001,
            flags: netlink::NAME_FLAG_APP_DIR,
            name: name.into(),
        });
    }
    result
}

#[test]
fn only_confirmed_results_update_names() {
    let calls = RefCell::new(Vec::new());
    let backend = Backend {
        apply: &|p| {
            calls.borrow_mut().push(("policy", p.len()));
            Ok(())
        },
        names: &|n| {
            calls.borrow_mut().push(("names", n.len()));
            Ok(())
        },
        query: &|| unreachable!(),
        layout: None,
        abi: None,
        watch_builds: None,
    };
    let mut guard = Guard::default();
    let mut names = NameTable::default();
    let mut sync = |observations: Vec<_>| {
        let mut inputs = observations.into_iter();
        sync_confirmed(
            &mut guard,
            &mut names,
            &backend,
            Duration::from_millis(1),
            || inputs.next().unwrap(),
        )
        .map(|out| out.action)
    };
    let valid = || Ok(resolved(Some("test.one")));
    assert_eq!(sync(vec![valid()]).unwrap(), Action::Applied);
    assert_eq!(calls.take(), [("policy", 1), ("names", 1)]);
    assert_eq!(
        sync(vec![Ok(resolved(None)), valid()]).unwrap(),
        Action::Unchanged
    );
    assert!(calls.take().is_empty());
    assert!(sync(vec![
        Ok(resolved(None)),
        Err(ResolveError::Other("db".into()))
    ])
    .is_err());
    assert!(calls.take().is_empty());
    assert_eq!(
        sync(vec![Ok(resolved(Some("test.two")))]).unwrap(),
        Action::Unchanged
    );
    assert_eq!(calls.take(), [("names", 1)]);
    let invalid = || Err(ResolveError::Config("invalid".into()));
    assert_eq!(sync(vec![invalid(), invalid()]).unwrap(), Action::Cleared);
    assert_eq!(calls.take(), [("policy", 0), ("names", 0)]);
    assert_eq!(sync(vec![valid()]).unwrap(), Action::Applied);
    calls.take();
    names.clear_tables(&backend).unwrap();
    assert_eq!(calls.take(), [("policy", 0), ("names", 0)]);
}

#[test]
fn failed_policy_never_publishes_names_and_failed_names_are_not_cached() {
    let count = Cell::new(0);
    let fail = Cell::new(true);
    let backend = Backend {
        apply: &|_| {
            if fail.replace(false) {
                return Err(io::Error::other("apply failed"));
            }
            Ok(())
        },
        names: &|_| {
            count.set(count.get() + 1);
            if count.get() == 1 {
                return Err(io::Error::other("name write failed"));
            }
            Ok(())
        },
        query: &|| unreachable!(),
        layout: None,
        abi: None,
        watch_builds: None,
    };
    let mut guard = Guard::default();
    let mut names = NameTable::default();
    let mut sync = || {
        sync_confirmed(&mut guard, &mut names, &backend, Duration::ZERO, || {
            Ok(resolved(Some("test.one")))
        })
    };
    assert!(sync().is_err());
    assert_eq!(count.get(), 0);
    sync().unwrap();
    sync().unwrap();
    sync().unwrap();
    assert_eq!(count.get(), 2);
}

#[test]
fn failed_names_retry_with_backoff_until_success() {
    let attempts = Cell::new(0);
    let fail_remaining = Cell::new(2u32);
    let backend = Backend {
        apply: &|_| unreachable!(),
        names: &|_| {
            attempts.set(attempts.get() + 1);
            if fail_remaining.replace(fail_remaining.get().saturating_sub(1)) > 0 {
                Err(io::Error::other("name write failed"))
            } else {
                Ok(())
            }
        },
        query: &|| unreachable!(),
        layout: None,
        abi: None,
        watch_builds: None,
    };
    let mut names = NameTable::default();
    names.sync(&backend, &[NameEntry {
        appid: 10001,
        flags: netlink::NAME_FLAG_APP_DIR,
        name: "test.one".into(),
    }]);
    assert_eq!(attempts.get(), 1);
    let due1 = names.next_due().unwrap();
    assert_eq!(names.flush(&backend, Instant::now()), NameSync::Degraded);
    assert_eq!(attempts.get(), 1);
    assert_eq!(names.flush(&backend, due1), NameSync::Degraded);
    assert_eq!(attempts.get(), 2);
    let due2 = names.next_due().unwrap();
    assert!(due2 > due1);
    assert_eq!(names.flush(&backend, due2), NameSync::Ok);
    assert_eq!(attempts.get(), 3);
    assert!(names.next_due().is_none());
    assert_eq!(names.flush(&backend, due2), NameSync::Ok);
    assert_eq!(attempts.get(), 3);
}

#[test]
fn failed_layout_push_retries_until_success() {
    let attempts = Cell::new(0);
    let fail_remaining = Cell::new(1u32);
    let push = |_: &crate::btf::Layout| {
        attempts.set(attempts.get() + 1);
        if fail_remaining.replace(fail_remaining.get().saturating_sub(1)) > 0 {
            Err(io::Error::other("layout write failed"))
        } else {
            Ok(())
        }
    };
    let layout = crate::btf::Layout {
        version: crate::btf::LAYOUT_VERSION,
        nameidata_dentry_off: 8,
        nameidata_flags_off: 56,
        dentry_parent_off: 24,
        nameidata_path_off: 0,
    };
    let mut retry = LayoutRetry::new(Some((&layout, &push)), None);
    let t0 = Instant::now();
    assert_eq!(retry.flush(t0), NameSync::Degraded);
    assert_eq!(attempts.get(), 1);
    let due = retry.next_due().unwrap();
    assert_eq!(retry.flush(t0), NameSync::Degraded);
    assert_eq!(attempts.get(), 1);
    assert_eq!(retry.flush(due), NameSync::Ok);
    assert_eq!(attempts.get(), 2);
    assert!(retry.next_due().is_none());
    assert_eq!(retry.flush(due), NameSync::Ok);
    assert_eq!(attempts.get(), 2);
}

#[test]
fn main_sync_retry_delay_sequence_is_exponential_to_cap() {
    let mut delay = RETRY;
    let mut sequence = Vec::new();
    for _ in 0..8 {
        sequence.push(delay.as_secs());
        delay = next_retry_delay(delay);
    }
    assert_eq!(sequence, [2, 4, 8, 16, 32, 64, 120, 120]);
}

#[test]
fn failed_sync_retries_back_off_and_keep_watcher() {
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Arc, Mutex};
    let dir = TempDir::new("backoff");
    let root = dir.0.join("misc");
    let config_dir = root.join("hide_my_applist_test");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(config_dir.join("config.json"), r#"{"scope":{}}"#).unwrap();
    let module_dir = dir.0.join("module");
    fs::create_dir_all(&module_dir).unwrap();
    let paths = Paths::new(module_dir);
    let stop = Arc::new(AtomicBool::new(false));
    let attempts = Arc::new(AtomicUsize::new(0));
    let builds = Arc::new(AtomicUsize::new(0));
    let times = Arc::new(Mutex::new(Vec::<Instant>::new()));
    let roots = vec![root];
    let stop_thread = stop.clone();
    let paths_thread = paths.clone();
    let attempts_thread = attempts.clone();
    let builds_thread = builds.clone();
    let times_thread = times.clone();
    let handle = std::thread::spawn(move || {
        let apply = move |_: &[Pair]| {
            let n = attempts_thread.fetch_add(1, Ordering::SeqCst) + 1;
            times_thread.lock().unwrap().push(Instant::now());
            if n <= 2 {
                Err(io::Error::other("apply failed"))
            } else {
                Ok(())
            }
        };
        let backend = Backend {
            apply: &apply,
            names: &|_| Ok(()),
            query: &|| Err(io::ErrorKind::Unsupported.into()),
            layout: None,
            abi: None,
            watch_builds: Some(&builds_thread),
        };
        run_loop(
            &roots,
            &paths_thread,
            backend,
            &stop_thread,
            test_timings(Duration::from_secs(5)),
            None,
        )
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if Status::read(&paths).is_some_and(|status| status.action == "cleared") {
            break;
        }
        assert!(Instant::now() < deadline, "sync did not recover");
        std::thread::sleep(Duration::from_millis(10));
    }
    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap().unwrap();
    assert_eq!(attempts.load(Ordering::SeqCst), 3);
    assert_eq!(
        builds.load(Ordering::SeqCst),
        1,
        "failed retries must keep the existing watcher"
    );
    let times = times.lock().unwrap();
    assert_eq!(times.len(), 3);
    let first_gap = times[1].duration_since(times[0]);
    let second_gap = times[2].duration_since(times[1]);
    assert!(first_gap >= Duration::from_millis(80), "{first_gap:?}");
    assert!(second_gap > first_gap, "{first_gap:?} vs {second_gap:?}");
}

#[test]
fn identical_status_states_are_not_rewritten() {
    use std::os::unix::fs::MetadataExt;
    let dir = TempDir::new("status-dedupe");
    let paths = Paths::new(&dir.0);
    let mut status = Status {
        pid: 7,
        action: "unchanged".into(),
        message: "no change".into(),
        config_path: "config.json".into(),
        apps: 3,
        pairs: 9,
        ..Status::default()
    };
    save_status(&paths, &mut status, false);
    let first = fs::metadata(paths.status()).unwrap();
    std::thread::sleep(Duration::from_millis(20));
    save_status(&paths, &mut status, false);
    let second = fs::metadata(paths.status()).unwrap();
    assert_eq!(second.ino(), first.ino());
    assert_eq!(second.modified().unwrap(), first.modified().unwrap());

    status.action = "error".into();
    status.message = "boom".into();
    save_status(&paths, &mut status, false);
    let third = fs::metadata(paths.status()).unwrap();
    assert_ne!(third.ino(), first.ino());
    std::thread::sleep(Duration::from_millis(20));
    save_status(&paths, &mut status, false);
    let fourth = fs::metadata(paths.status()).unwrap();
    assert_eq!(fourth.ino(), third.ino());

    status.action = "applied".into();
    status.message = "ok".into();
    save_status(&paths, &mut status, true);
    let applied = Status::read(&paths).unwrap();
    assert!(applied.updated > 0);
    assert_eq!(applied.updated, status.updated);
    status.action = "unchanged".into();
    status.message = "no change".into();
    save_status(&paths, &mut status, false);
    let later = Status::read(&paths).unwrap();
    assert_eq!(later.action, "unchanged");
    assert_eq!(later.updated, applied.updated);
}

#[test]
fn permanent_name_failures_block_and_produce_failed_reply() {
    fn invalid() -> io::Error {
        io::Error::new(io::ErrorKind::InvalidInput, "package name table too large")
    }
    fn einval() -> io::Error {
        io::Error::from_raw_os_error(22)
    }
    for make_err in [invalid as fn() -> io::Error, einval] {
        let calls = Cell::new(0);
        let backend = Backend {
            apply: &|_| unreachable!(),
            names: &|_| {
                calls.set(calls.get() + 1);
                Err(make_err())
            },
            query: &|| unreachable!(),
            layout: None,
            abi: None,
            watch_builds: None,
        };
        let mut names = NameTable::default();
        let entries = [NameEntry {
            appid: 10001,
            flags: 0,
            name: "com.foo".into(),
        }];
        assert_eq!(names.sync(&backend, &entries), NameSync::Degraded);
        assert_eq!(calls.get(), 1);
        assert!(names.blocked.is_some());
        assert_eq!(names.next_due(), None);
        assert_eq!(
            names.flush(&backend, Instant::now() + Duration::from_secs(3600)),
            NameSync::Degraded
        );
        assert_eq!(calls.get(), 1);

        let (ok, message) = sync_reply("applied", "policy applied", &names, None);
        assert!(!ok);
        assert!(message.contains("policy applied but name table sync failed"));
        let dir = TempDir::new("reply");
        let paths = Paths::new(&dir.0);
        write_reply(&paths, "req-1", ok, &message);
        let text = fs::read_to_string(paths.result_for("req-1")).unwrap();
        let (id, parsed_ok, parsed_message) = state::parse_result(&text).unwrap();
        assert_eq!(id, "req-1");
        assert!(!parsed_ok);
        assert!(parsed_message.contains("name table sync failed"));

        // An explicit sync event clears the block and tries again.
        assert_eq!(names.sync(&backend, &entries), NameSync::Degraded);
        assert_eq!(calls.get(), 2);
    }
}

#[test]
fn unsupported_name_table_is_not_degraded() {
    let backend = Backend {
        apply: &|_| unreachable!(),
        names: &|_| Err(io::Error::new(io::ErrorKind::Unsupported, "old kernel")),
        query: &|| unreachable!(),
        layout: None,
        abi: None,
        watch_builds: None,
    };
    let mut names = NameTable::default();
    let entries = [NameEntry {
        appid: 10001,
        flags: 0,
        name: "com.foo".into(),
    }];
    assert_eq!(names.sync(&backend, &entries), NameSync::Unsupported);
    assert_eq!(names.next_due(), None);
    let (ok, message) = sync_reply("applied", "policy applied", &names, None);
    assert!(ok);
    assert_eq!(message, "policy applied");
}

#[test]
fn system_flag_failure_keeps_cached_database() {
    use crate::hma;
    let dir = TempDir::new("pkg-cache-flags");
    let file = dir.0.join("packages.list");
    fs::write(&file, b"com.caller.black 10100\n").unwrap();
    let stamp = config::file_stamp(&file);
    let blacklist = hma::parse_value(
        &serde_json::json!({
            "scope": {"com.caller.black": {"extraAppList": ["com.target.extra"]}}
        }),
        None,
    )
    .unwrap();
    let whitelist = hma::parse_value(
        &serde_json::json!({"scope": {"com.caller.white": {"useWhitelist": true}}}),
        None,
    )
    .unwrap();
    let mut cache = PackageCache::default();
    let loads = Cell::new(0);
    let first = cache
        .load_for_rules_with(
            &blacklist,
            stamp.clone(),
            || {
                loads.set(loads.get() + 1);
                let mut db = PackageDb::new();
                db.add("com.caller.black", 10100);
                db.add("com.caller.white", 10101);
                db.add("com.target.extra", 10200);
                Ok(db)
            },
            |_| unreachable!(),
        )
        .unwrap();
    assert_eq!(loads.get(), 1);
    let result = cache.load_for_rules_with(
        &whitelist,
        stamp.clone(),
        || Err("must not reload".into()),
        |_| false,
    );
    assert!(result.is_err());
    assert_eq!(loads.get(), 1);
    let cached = cache.db.as_ref().expect("cache retained after flag failure");
    assert!(Rc::ptr_eq(&first, cached));
    assert_eq!(cache.stamp, stamp);
    let guard = cached.borrow();
    assert!(guard.find("com.caller.white").is_some());
    assert!(!guard.has_system_flags());
    assert!(guard.entries().iter().all(|entry| !entry.system));
}

fn arm_test_abi() -> crate::btf::Abi {
    crate::btf::Abi {
        version: 1,
        ..Default::default()
    }
}

fn arm_test_state(armed: bool) -> PolicyState {
    PolicyState {
        generation: 0,
        count: 0,
        zwc: Default::default(),
        abi: crate::netlink::AbiState {
            aware: true,
            required: !armed,
            ready: true,
            armed,
        },
        version_code: 24,
        state_version: 2,
    }
}

fn arm_test_paths(dir: &TempDir) -> (PathBuf, Paths) {
    let root = dir.0.join("misc");
    let config_dir = root.join("hide_my_applist_test");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(config_dir.join("config.json"), r#"{"scope":{}}"#).unwrap();
    let module_dir = dir.0.join("module");
    fs::create_dir_all(&module_dir).unwrap();
    (root, Paths::new(module_dir))
}

fn wait_until(deadline: Duration, what: &str, mut cond: impl FnMut() -> bool) {
    let end = Instant::now() + deadline;
    loop {
        if cond() {
            return;
        }
        assert!(Instant::now() < end, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn wait_arm_reply(paths: &Paths, id: &str) -> (bool, String) {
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
        assert!(Instant::now() < deadline, "timed out waiting for reply {id}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn armed_startup_skips_set_abi_and_leaves_marker_untouched() {
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;
    let dir = TempDir::new("arm-armed");
    let (root, paths) = arm_test_paths(&dir);
    fs::write(paths.arm_attempt(), "previous-boot-id\n").unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let pushes = Arc::new(AtomicUsize::new(0));
    let applies = Arc::new(AtomicUsize::new(0));
    let stop_t = stop.clone();
    let pushes_t = pushes.clone();
    let applies_t = applies.clone();
    let paths_t = paths.clone();
    let roots = vec![root];
    let handle = std::thread::spawn(move || {
        let abi = arm_test_abi();
        let query = || Ok(arm_test_state(true));
        let push = |_: &crate::btf::Abi| {
            pushes_t.fetch_add(1, Ordering::SeqCst);
            Ok(())
        };
        let apply = |_: &[Pair]| {
            applies_t.fetch_add(1, Ordering::SeqCst);
            Ok(())
        };
        run_loop_for_test_with_abi(
            &roots,
            &paths_t,
            &stop_t,
            apply,
            query,
            &abi,
            push,
            Duration::from_millis(200),
        )
    });
    wait_until(Duration::from_secs(5), "initial policy apply", || {
        applies.load(Ordering::SeqCst) >= 1
    });
    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap().unwrap();
    assert_eq!(pushes.load(Ordering::SeqCst), 0);
    assert_eq!(
        fs::read_to_string(paths.arm_attempt()).unwrap(),
        "previous-boot-id\n"
    );
}

#[test]
fn delayed_arm_writes_marker_arms_once_and_clears_after_grace() {
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;
    let dir = TempDir::new("arm-delayed");
    let (root, paths) = arm_test_paths(&dir);
    let stop = Arc::new(AtomicBool::new(false));
    let armed = Arc::new(AtomicBool::new(false));
    let pushes = Arc::new(AtomicUsize::new(0));
    let applies = Arc::new(AtomicUsize::new(0));
    let stop_t = stop.clone();
    let armed_t = armed.clone();
    let pushes_t = pushes.clone();
    let applies_t = applies.clone();
    let paths_t = paths.clone();
    let marker_check = paths.clone();
    let roots = vec![root];
    let handle = std::thread::spawn(move || {
        let abi = arm_test_abi();
        let query_armed = armed_t.clone();
        let query = move || Ok(arm_test_state(query_armed.load(Ordering::SeqCst)));
        let push_armed = armed_t.clone();
        let push = move |_: &crate::btf::Abi| {
            assert_eq!(
                marker_check.arm_attempt_boot(),
                state::boot_id(),
                "marker must exist with the current boot id before SET_ABI"
            );
            pushes_t.fetch_add(1, Ordering::SeqCst);
            push_armed.store(true, Ordering::SeqCst);
            Ok(())
        };
        let apply = move |_: &[Pair]| {
            applies_t.fetch_add(1, Ordering::SeqCst);
            Ok(())
        };
        run_loop_for_test_with_abi(
            &roots,
            &paths_t,
            &stop_t,
            apply,
            query,
            &abi,
            push,
            Duration::from_millis(1200),
        )
    });
    wait_until(Duration::from_secs(5), "SET_ABI once", || {
        pushes.load(Ordering::SeqCst) >= 1
    });
    wait_until(Duration::from_secs(5), "policy apply after arm", || {
        applies.load(Ordering::SeqCst) >= 1
    });
    assert_eq!(pushes.load(Ordering::SeqCst), 1);
    assert!(paths.arm_attempt_boot().is_some(), "marker kept during grace");
    wait_until(Duration::from_secs(5), "marker removed after grace", || {
        paths.arm_attempt_boot().is_none()
    });
    assert_eq!(pushes.load(Ordering::SeqCst), 1);
    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap().unwrap();
    assert_eq!(pushes.load(Ordering::SeqCst), 1);
}

#[test]
fn stale_arm_marker_blocks_auto_arm_until_manual_request() {
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;
    let dir = TempDir::new("arm-stale");
    let (root, paths) = arm_test_paths(&dir);
    fs::write(paths.arm_attempt(), "stale-boot-id\n").unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let armed = Arc::new(AtomicBool::new(false));
    let pushes = Arc::new(AtomicUsize::new(0));
    let applies = Arc::new(AtomicUsize::new(0));
    let stop_t = stop.clone();
    let armed_t = armed.clone();
    let pushes_t = pushes.clone();
    let applies_t = applies.clone();
    let paths_t = paths.clone();
    let roots = vec![root];
    let handle = std::thread::spawn(move || {
        let abi = arm_test_abi();
        let query_armed = armed_t.clone();
        let query = move || Ok(arm_test_state(query_armed.load(Ordering::SeqCst)));
        let push_armed = armed_t.clone();
        let push = move |_: &crate::btf::Abi| {
            pushes_t.fetch_add(1, Ordering::SeqCst);
            push_armed.store(true, Ordering::SeqCst);
            Ok(())
        };
        let apply = move |_: &[Pair]| {
            applies_t.fetch_add(1, Ordering::SeqCst);
            Ok(())
        };
        run_loop_for_test_with_abi(
            &roots,
            &paths_t,
            &stop_t,
            apply,
            query,
            &abi,
            push,
            Duration::from_millis(1200),
        )
    });
    std::thread::sleep(Duration::from_millis(350));
    assert_eq!(pushes.load(Ordering::SeqCst), 0, "no automatic SET_ABI");
    assert_eq!(
        applies.load(Ordering::SeqCst),
        0,
        "no policy commit while unarmed"
    );
    assert_eq!(
        fs::read_to_string(paths.arm_attempt()).unwrap(),
        "stale-boot-id\n"
    );

    state::write_atomic(
        &paths.request_for("arm-1"),
        &state::render_request("arm-1", RequestCommand::Arm, state::now_ms()),
    )
    .unwrap();
    let (ok, message) = wait_arm_reply(&paths, "arm-1");
    assert!(ok, "{message}");
    assert!(message.contains("armed"), "{message}");
    assert_eq!(pushes.load(Ordering::SeqCst), 1);
    wait_until(Duration::from_secs(5), "policy apply after manual arm", || {
        applies.load(Ordering::SeqCst) >= 1
    });
    wait_until(
        Duration::from_secs(5),
        "marker removed after manual arm grace",
        || paths.arm_attempt_boot().is_none(),
    );
    assert_eq!(pushes.load(Ordering::SeqCst), 1);
    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap().unwrap();
}

#[test]
fn permanent_abi_rejection_removes_marker_and_stops_retries() {
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;
    let dir = TempDir::new("arm-permanent");
    let (root, paths) = arm_test_paths(&dir);
    let stop = Arc::new(AtomicBool::new(false));
    let pushes = Arc::new(AtomicUsize::new(0));
    let applies = Arc::new(AtomicUsize::new(0));
    let stop_t = stop.clone();
    let pushes_t = pushes.clone();
    let applies_t = applies.clone();
    let paths_t = paths.clone();
    let roots = vec![root];
    let handle = std::thread::spawn(move || {
        let abi = arm_test_abi();
        let query = || Ok(arm_test_state(false));
        let push = |_: &crate::btf::Abi| {
            pushes_t.fetch_add(1, Ordering::SeqCst);
            Err(io::Error::from_raw_os_error(22))
        };
        let apply = move |_: &[Pair]| {
            applies_t.fetch_add(1, Ordering::SeqCst);
            Ok(())
        };
        run_loop_for_test_with_abi(
            &roots,
            &paths_t,
            &stop_t,
            apply,
            query,
            &abi,
            push,
            Duration::from_millis(200),
        )
    });
    wait_until(Duration::from_secs(5), "rejected SET_ABI attempt", || {
        pushes.load(Ordering::SeqCst) >= 1
    });
    wait_until(Duration::from_secs(5), "marker removed after rejection", || {
        paths.arm_attempt_boot().is_none()
    });
    std::thread::sleep(Duration::from_millis(350));
    assert_eq!(pushes.load(Ordering::SeqCst), 1, "no retry after -EINVAL");
    assert_eq!(applies.load(Ordering::SeqCst), 0);
    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap().unwrap();
}
