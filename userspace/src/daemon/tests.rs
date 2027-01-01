// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use std::cell::{Cell, RefCell};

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
    };
    let mut names = NameTable::default();
    names.sync(&backend, &[NameEntry {
        appid: 10001,
        flags: netlink::NAME_FLAG_APP_DIR,
        name: "test.one".into(),
    }]);
    assert_eq!(attempts.get(), 1);
    let due1 = names.next_due().unwrap();
    assert!(!names.flush(&backend, Instant::now()));
    assert_eq!(attempts.get(), 1);
    assert!(!names.flush(&backend, due1));
    assert_eq!(attempts.get(), 2);
    let due2 = names.next_due().unwrap();
    assert!(due2 > due1);
    assert!(names.flush(&backend, due2));
    assert_eq!(attempts.get(), 3);
    assert!(names.next_due().is_none());
    assert!(names.flush(&backend, due2));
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
    };
    let mut retry = LayoutRetry::new(&layout, &push);
    let t0 = Instant::now();
    assert!(!retry.flush(t0));
    assert_eq!(attempts.get(), 1);
    let due = retry.next_due().unwrap();
    assert!(!retry.flush(t0));
    assert_eq!(attempts.get(), 1);
    assert!(retry.flush(due));
    assert_eq!(attempts.get(), 2);
    assert!(retry.next_due().is_none());
    assert!(retry.flush(due));
    assert_eq!(attempts.get(), 2);
}
