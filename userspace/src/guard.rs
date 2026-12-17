// SPDX-License-Identifier: GPL-2.0-only
//! Daemon policy guard: tracks what the kernel table should contain and
//! revokes a stale table once a broken/absent configuration is confirmed.
use crate::policy::Pair;
use std::io;
use std::thread;
use std::time::Duration;

#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
pub const CONFIRM: Duration = Duration::from_millis(300);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Observation {
    /// Config has scoped apps and resolved successfully (pairs may be empty).
    Rules(Vec<Pair>),
    /// Config is a valid object with no scoped apps; confirm before clearing.
    Empty(String),
    /// Config is missing, unreadable or structurally malformed; confirm before clearing.
    Invalid(String),
    /// Transient failure (package database etc.); keep the current table.
    Failure(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Applied,
    Unchanged,
    Cleared,
    Latched,
}

#[derive(Default)]
pub struct Guard {
    /// Last successfully applied table, or None when the kernel state is unknown
    /// (e.g. a submission failed after it may have reached the kernel).
    applied: Option<Vec<Pair>>,
    /// Last desired table for periodic reconciliation against external changes.
    desired: Option<Vec<Pair>>,
    invalid_latched: bool,
}

impl Guard {
    pub fn process(
        &mut self,
        mut observe: impl FnMut() -> Observation,
        apply: impl FnOnce(&[Pair]) -> io::Result<()>,
        grace: Duration,
    ) -> io::Result<Action> {
        let mut observation = observe();
        if matches!(observation, Observation::Invalid(_) | Observation::Empty(_))
            && !grace.is_zero()
        {
            thread::sleep(grace);
            observation = observe();
        }
        match observation {
            Observation::Rules(pairs) => {
                self.invalid_latched = false;
                if self.applied.as_deref() == Some(pairs.as_slice()) {
                    self.desired = Some(pairs);
                    return Ok(Action::Unchanged);
                }
                match apply(&pairs) {
                    Ok(()) => {
                        self.desired = Some(pairs.clone());
                        self.applied = Some(pairs);
                        Ok(Action::Applied)
                    }
                    Err(e) => {
                        // The kernel may have committed before the error was
                        // reported; do not trust the cached state afterwards.
                        self.applied = None;
                        Err(e)
                    }
                }
            }
            Observation::Invalid(_) | Observation::Empty(_) => {
                if self.invalid_latched {
                    return Ok(Action::Latched);
                }
                match apply(&[]) {
                    Ok(()) => {
                        let empty = Vec::new();
                        self.desired = Some(empty.clone());
                        self.applied = Some(empty);
                        self.invalid_latched = true;
                        Ok(Action::Cleared)
                    }
                    Err(e) => {
                        self.applied = None;
                        Err(e)
                    }
                }
            }
            Observation::Failure(message) => Err(io::Error::other(message)),
        }
    }

    #[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
    pub fn desired_len(&self) -> Option<usize> {
        self.desired.as_ref().map(Vec::len)
    }

    /// Re-apply the last desired table so external writers (`--clear`, `--once`)
    /// cannot leave the kernel diverged from what this daemon last resolved.
    pub fn reconcile(&mut self, apply: impl FnOnce(&[Pair]) -> io::Result<()>) -> io::Result<bool> {
        let Some(desired) = self.desired.clone() else {
            return Ok(false);
        };
        match apply(&desired) {
            Ok(()) => {
                self.applied = Some(desired);
                Ok(true)
            }
            Err(e) => {
                // External state is unknown now; release the revocation latch
                // so the next process() actually submits the clear again.
                self.applied = None;
                self.invalid_latched = false;
                Err(e)
            }
        }
    }
}
