// SPDX-License-Identifier: GPL-2.0-only
use crate::hma::{is_reserved, HmaRules, MANAGER_PACKAGE};
use crate::netlink::{APP_UID_MAX, APP_UID_MIN};
use crate::packages::PackageDb;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pair {
    pub caller: u32,
    pub target: u32,
}

/// Resolve the rules against the installed package list into sorted, unique
/// (caller appId, target appId) pairs restricted to the kernel's app UID range.
pub fn build(rules: &HmaRules, db: &PackageDb) -> Vec<Pair> {
    let mut pairs = Vec::new();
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
                pairs.push(Pair {
                    caller: caller_pkg.appid,
                    target: target.appid,
                });
            }
        }
    }
    pairs.sort();
    pairs.dedup();
    pairs
}
