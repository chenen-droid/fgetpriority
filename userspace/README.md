# fgp-sync

Rust userspace tool that resolves HMA-OSS hidden-app rules into
`fgetpriority`'s kernel policy table and keeps it in sync. It replaces the
former C implementation while keeping the same command line.

## Build

```sh
# Android ARM64 (uses the NDK clang as linker)
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android30-clang"
cargo build --locked --release --target aarch64-linux-android
```

The resulting binary is `target/aarch64-linux-android/release/fgp-sync`.
The module ZIP workflow copies it to `module/bin/fgp-sync`.

## Usage

```sh
fgp-sync [--once | --dump | --daemon | --clear | --resume | --status]
```

All modes are mutually exclusive; combining them exits with status 2.
With no mode flag, `--once` is the default.

- `--once`: resolve the configuration and apply it once. Missing, malformed
  or empty configurations are confirmed after 300 ms before an empty policy
  is uploaded. If a daemon is running, the request is sent to the daemon
  instead of writing directly.
- `--dump`: read-only; print resolved `caller target` appId pairs without
  writing anything.
- `--daemon`: keep watching the configuration and package database, and
  re-sync on changes.
- `--clear`: clear the active table and **pause** daemon management. The
  pause is persisted (`fgp-sync.paused`), survives daemon restarts and
  reboots, and prevents the daemon from re-applying rules. Use `--resume`
  to leave this state. If a daemon is running the clear/pause request is
  routed through it; otherwise the CLI performs the clear directly and
  writes the pause marker.
- `--resume`: clear the pause marker and resume management. A running
  daemon resets its cached state and applies the current configuration
  immediately; without a daemon the command applies once.
- `--status`: read-only diagnostics: daemon running/pid, pause flag, last
  stored sync result, current configuration classification, and (when the
  loaded kernel supports `FGP_CMD_GET_STATE`) the observed kernel table
  generation and pair count.

### Exit status

- `--once`: 0 when the table was updated or the request succeeded (including
  a fail-open clear for an invalid/empty configuration); 1 on resolution,
  upload, clearing or daemon-request failure; 2 for usage errors.
- `--dump` / `--status`: 0 when the read-only check completed; 1 only for
  dump resolution failures.
- `--clear` / `--resume`: 0 when the operation and daemon reply succeeded;
  1 otherwise.
- `--daemon`: 0 when an existing instance holds the lock or the daemon stops
  cleanly; 1 on fatal/lock errors.

## Shared state files

All state lives in `/data/adb/modules/fgetpriority/`:

| File | Purpose |
|---|---|
| `fgp-sync.lock` | `flock` single-instance lock |
| `fgp-sync.pid` | daemon pid written while running |
| `fgp-sync.paused` | persistent manual-clear / pause marker |
| `fgp-sync.request` | CLI → daemon control request (clear / resume / once) |
| `fgp-sync.result` | daemon → CLI single reply, matched by request id |
| `fgp-sync.status` | last sync action/message/config summary for `--status` |

The daemon is the single writer while running: `--once`, `--clear` and
`--resume` are routed through the request/result files and a `SIGUSR1`
wakeup. When no daemon is running, the CLI may write the kernel directly.

## Configuration states

The configuration is classified before touching the package database:

- **Valid with scoped apps**: rules are computed and uploaded immediately.
  A valid configuration that resolves to zero pairs uploads an empty table.
  If the package database or package-manager query fails, or the pair count
  exceeds the kernel limit, the current table is kept and the sync retries.
- **Valid but empty scope** (missing or empty `scope`): confirmed after
  300 ms, then the table is cleared. The package database is not consulted,
  so clearing never depends on PackageManager being available.
- **Missing/unreadable/malformed**: confirmed after 300 ms, then the table
  is cleared.
- Unknown fields are ignored, but known fields (`scope` entries, their
  boolean/list fields, `templates`, `ignoredPackagesForPresets`) must have
  the expected JSON types or the configuration is rejected as malformed.

A failed clear or submission retries after 2 s. Event-driven observations of
the same invalid episode are latched and do not re-clear until a valid
configuration returns; the 30 s reconciliation still re-applies the desired
empty table to override external writers.

## Daemon behavior

- **Manual pause has priority**: while `fgp-sync.paused` exists the daemon
  does not resolve/apply configuration. A running pause still retries the
  empty-table clear until it succeeds. Exiting and restarting the daemon
  keeps the paused state; only `--resume` leaves it.
- **Non-blocking inotify**: the event loop uses `poll` with a timeout and
  never issues blocking reads; the read loop also checks the deadline during
  event storms. Unrelated files are filtered out; atomic replacement,
  directory replacement and queue overflow trigger a fresh watch. Watch
  registration failures are logged. If inotify cannot be initialized, the
  daemon still performs the initial check and periodic checks instead of
  skipping revocation.
- **Bounded resources**: parsed data is owned per sync cycle and dropped
  afterwards; file descriptors are owned by RAII. Policy building stops once
  the unique pair count exceeds the kernel limit (`262144` pairs). Package
  manager commands run without helper threads, use a 5 s hard timeout, cap
  captured output, and require a successful exit code plus valid parsed
  output before their data is accepted.
- **Low idle wakeups**: in production the event loop waits on `poll` until
  the next event, signal or 30 s check; signals (`SIGTERM`/`SIGUSR1`) wake it
  immediately, so there is no timer-driven 500 ms/100 ms polling while idle
  or paused. The parsed package database is cached while `packages.list` is
  unchanged, so configuration-only changes no longer rerun the
  PackageManager command; the cache is invalidated when `packages.list`
  changes or loading fails.
- **State safety**: after a failed submission (including a failed periodic
  reconciliation) the cached kernel state is treated as unknown and the
  revocation latch is released, so the next sync—and the 2 s retry—always
  re-submits.
- **Observed kernel state (GET_STATE)**: the kernel increments a 64-bit
  `generation` on every accepted commit and exposes `generation` + active
  `count` through `FGP_CMD_GET_STATE`. After each successful apply the daemon
  records the observed generation/count. The 30 s periodic check then only
  queries this state: if it matches and the count equals the desired table,
  nothing is rewritten; if it drifted (external writer, kernel reload, count
  mismatch), the daemon re-applies the desired table and records the new
  generation. While paused, the same query detects a non-empty external
  write and re-clears it. Kernels without `GET_STATE` (old `.ko`) fall back
  to the previous periodic policy rewrite.
- Single-instance locking via `fgp-sync.lock`; failure to acquire the lock
  exits with an error instead of running unlocked.
- `SIGTERM`/`SIGINT` stop the daemon cleanly.

## Tests

```sh
cargo test --locked --offline
```

Linux/Android builds also run inotify, descriptor-leak and memory-growth
tests. The full daemon loop test requires an Android device/emulator with a
package database. Useful device invocation:

```sh
adb shell 'cd /data/local/tmp/fgp-rust-test &&
  TMPDIR=/data/local/tmp/fgp-rust-test ./fgp-sync-tests --test-threads=1 --nocapture'
```
