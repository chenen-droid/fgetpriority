// SPDX-License-Identifier: GPL-2.0-only
use crate::hma::{is_reserved, HmaRules, MANAGER_PACKAGE};
use crate::netlink::{APP_UID_MAX, APP_UID_MIN, MAX_PAIRS};
use crate::packages::PackageDb;
use std::collections::BTreeSet;
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pair {
    pub caller: u32,
    pub target: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub struct TooManyPairs;

impl fmt::Display for TooManyPairs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "more than {MAX_PAIRS} pairs")
    }
}

/// Resolve the rules against the installed package list into sorted, unique
/// (caller appId, target appId) pairs restricted to the kernel's app UID range.
/// Building stops as soon as the unique pair count exceeds the kernel limit.
pub fn build(rules: &HmaRules, db: &PackageDb) -> Result<Vec<Pair>, TooManyPairs> {
    let mut pairs = BTreeSet::new();
    for app in rules.apps() {
        let Some(caller_pkg) = db.find(&app.name) else {
            continue;
        };
        if !(APP_UID_MIN..=APP_UID_MAX).contains(&caller_pkg.appid) {
            continue;
        }
        if app.name == MANAGER_PACKAGE || is_reserved(&app.name) {
            continue;
        }
        for target in db.entries() {
            if !(APP_UID_MIN..=APP_UID_MAX).contains(&target.appid) {
                continue;
            }
            if app.name == target.name {
                continue;
            }
            if rules.should_hide(&app.name, &target.name, target.system) {
                pairs.insert(Pair {
                    caller: caller_pkg.appid,
                    target: target.appid,
                });
                if pairs.len() > MAX_PAIRS {
                    return Err(TooManyPairs);
                }
            }
        }
    }
    Ok(pairs.into_iter().collect())
}
