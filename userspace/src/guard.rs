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
    /// Configuration parsed successfully; includes an empty rule set.
    Rules(Vec<Pair>),
    /// Configuration is missing, unreadable or malformed.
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
    applied: Option<Vec<Pair>>,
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
        if matches!(observation, Observation::Invalid(_)) && !grace.is_zero() {
            thread::sleep(grace);
            observation = observe();
        }
        match observation {
            Observation::Rules(pairs) => {
                self.invalid_latched = false;
                if self.applied.as_deref() == Some(pairs.as_slice()) {
                    return Ok(Action::Unchanged);
                }
                apply(&pairs)?;
                self.applied = Some(pairs);
                Ok(Action::Applied)
            }
            Observation::Invalid(_) => {
                if self.invalid_latched {
                    return Ok(Action::Latched);
                }
                apply(&[])?;
                self.applied = Some(Vec::new());
                self.invalid_latched = true;
                Ok(Action::Cleared)
            }
            Observation::Failure(message) => Err(io::Error::other(message)),
        }
    }
}
