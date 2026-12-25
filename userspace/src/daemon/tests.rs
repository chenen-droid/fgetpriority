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
