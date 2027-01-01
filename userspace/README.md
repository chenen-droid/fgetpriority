# fgp-sync

Rust userspace tool that resolves HMA-OSS hidden-app rules into
`fgetpriority`'s kernel policy table and keeps it in sync. It replaces the
former C implementation while keeping the same command line.

## Build

Use Rust 1.89 or later for the standard library file locking API.

```sh
# Android ARM64 (uses the NDK clang as linker)
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android30-clang"
cargo build --locked --release --target aarch64-linux-android
```

The resulting binary is `target/aarch64-linux-android/release/fgp-sync`.
The module ZIP workflow copies it to `module/bin/fgp-sync`.

## Usage

```sh
fgp-sync [--once | --dump | --daemon | --clear | --resume | --status | --status-brief]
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
- `--clear` persists the pause marker (`fgp-sync.paused`) before clearing.
  The marker survives daemon restarts and reboots. Failure to persist it
  stops the command. If clearing fails, management stays paused and a
  running daemon retries the clear. Use `--resume` to resume management.
- `--resume`: clear the pause marker and resume management. A running
  daemon resets its cached state and applies the current configuration
  immediately; without a daemon the command applies once.
- `--status`: read-only diagnostics: daemon running/pid, pause flag, last
  stored sync result, current configuration classification, and (when the
  loaded kernel supports `FGP_CMD_GET_STATE`) the observed kernel table
  generation and pair count.
- `--status-brief` prints read-only `key=value` records for Action. It checks the
  daemon, pause marker and kernel table, then reports the last stored event.
  It never resolves configuration or starts a PackageManager command.
  Read `kernel_pairs` only when `kernel_available=1`. The optional `last_apps`
  and `last_pairs` describe the last applied or unchanged configuration. A
  confirmed clear reports `last_clear_reason` (missing, invalid or empty).
  `name_sync` is `ok`, `degraded` (the name or layout table failed to sync and
  the card shows a path-table warning) or `unsupported` (older kernel).

### Root manager status

`service.sh` detects the locale and resolves `ksud` or `apd` from trusted
PATH entries and known installation directories. It probes temporary
`override.description` support with its startup message and passes the same
absolute executable path to the daemon in `FGP_MANAGER_BIN`. Action uses the
same discovery logic without writing a probe.

Other managers use an atomic, single-line replacement of the installed
`module.prop` description. The installer saves the version code and default
description in `.fgp-description`. The first fallback write also creates
this backup if missing. On return to native overrides, uninstall, or an
observed disable/removal during publication, the helper can restore the
description for that version while preserving unrelated metadata. It accepts
both LF and CRLF and writes LF.

The daemon uses its existing events and kernel observations. Identical cards
skip file access and child processes. A failed publication of the same card
can retry on a regular event after five minutes. There is no separate polling
timer. A daemon launched outside the module service without `FGP_DISPLAY`
does not publish a card.

The card is a snapshot. A forced stop or disabling the module before it
can run cleanup can leave the last description visible. No separate service
watches for this. Action runs `fgp-sync --status-brief` once. It never requests
a sync or changes pause state. Use `--status` to resolve the configuration
again when troubleshooting.

### Exit status

- `--once`: 0 when the table was updated or the request succeeded (including
  a fail-open clear for an invalid/empty configuration); 1 on resolution,
  upload, clearing or daemon-request failure; 2 for usage errors.
- `--dump` / `--status` / `--status-brief`: 0 when the read-only check completed; 1 only for
  dump resolution failures.
- `--clear` / `--resume`: 0 when the operation and daemon reply succeeded;
  1 otherwise.
- `--daemon`: 0 when an existing instance holds the lock or the daemon stops
  cleanly; 1 on fatal/lock errors.

## Shared state files

State files live in `/data/adb/modules/fgetpriority-next/`.

| File | Purpose |
|---|---|
| `fgp-sync.lock` | Exclusive lock shared by the daemon and direct CLI writers |
| `fgp-sync.pid` | daemon pid written while running |
| `fgp-sync.paused` | persistent manual-clear / pause marker |
| `fgp-sync.request.<id>` | One request per CLI invocation (clear / resume / once) |
| `fgp-sync.result.<id>` | Reply for the matching request |
| `fgp-sync.status` | last sync action/message/config summary for `--status` |

The daemon holds the lock for its lifetime. Clients send requests to the
running daemon through the request files and a `SIGUSR1` wakeup. If a
direct writer owns the lock or the daemon is starting, contenders wait up
to 30 seconds for the lock or the daemon PID, polling with a delay that grows
from 20 ms to 200 ms. A direct CLI holds the lock
while checking pause, resolving inputs, updating markers and submitting
both tables. Read-only commands do not need the lock.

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

Reading configuration has no kernel side effects. After confirmation, the
daemon commits any policy change before publishing the corresponding names.
A confirmed clear also clears the optional name table. A name-only change
can be submitted without rewriting the policy. The two operations are
separate. A name write failure is logged and leaves the name cache unknown
for the next sync. Older kernels can omit name table support.

A failed policy clear or submission retries after 2 s. Event-driven observations of
the same invalid episode are latched and do not re-clear until a valid
configuration returns; the periodic reconciliation still re-applies the desired
empty table to override external writers.

## Daemon behavior

- **Manual pause has priority**: while `fgp-sync.paused` exists the daemon
  does not resolve/apply configuration. A running pause still retries the
  empty-table clear until it succeeds. Exiting and restarting the daemon
  keeps the paused state; only `--resume` leaves it.
- **Non-blocking inotify** uses `ppoll` with a timeout and
  never issues blocking reads; the read loop also checks the deadline during
  event storms. Unrelated files are filtered out; atomic replacement,
  directory replacement and queue overflow trigger a fresh watch. Watched
  paths are the HMA-OSS config directories plus `/data/system/packages.list`
  directly (in-place rewrite and atomic replacement are both handled), so
  installs and uninstalls update the policy after the short debounce instead
  of waiting for the periodic check. Watch registration failures are logged.
  If inotify cannot be initialized, the daemon still performs the initial
  check and periodic checks instead of skipping revocation.
- **Bounded resources**: parsed data is owned per sync cycle and dropped
  afterwards; file descriptors are owned by RAII. Policy building stops once
  the unique pair count exceeds the kernel limit (`262144` pairs). Package
  manager commands run without helper threads, use a 5 s hard timeout, cap
  captured output, and require a successful exit code plus valid parsed
  output before their data is accepted. After stdout closes, the first
  exit check delay is 2 ms and doubles up to 50 ms within the same deadline.
- **Low idle wakeups** come from waiting for an event, signal or the adaptive
  periodic check, and from reusing one generic netlink socket with a cached
  family id instead of opening/resolving a socket on every operation. The
  periodic interval starts at 30 s and doubles up to 120 s while inputs and
  the observed kernel state are stable; any event, control request, change
  or failure resets it to 30 s. While no HMA-OSS config exists it stays at
  30 s so a newly created config directory is discovered promptly. The
  single-threaded daemon blocks `SIGUSR1` during work. The next `ppoll`
  atomically unblocks it so a request arriving during confirmation wakes the
  loop even if no files change. This also works while paused or without
  inotify. The parsed package database (including `app_dir` results from
  `cmd package list packages -f`) and system-package flags are cached while
  `packages.list` is unchanged, so configuration-only changes do not rerun the
  PackageManager commands. A failed system-flag query only invalidates that
  flag set; the base database is kept.
- **Failure backoff**: a failed main sync retries after 2, 4, 8, 16, 32, 64
  and then 120 s. A changed config/package stamp, an inotify change event or a
  manual `--once`/`--resume` resets the delay to 2 s and retries immediately.
  Failed retries keep the existing inotify watcher; it is rebuilt only after a
  reattach/queue-overflow or watch error.
- **Name and layout sync**: local validation errors (`InvalidInput`) and an
  explicit kernel `-EINVAL` are permanent, so they are not retried on a timer
  until a new explicit sync event arrives. Transient transport errors keep the
  exponential backoff up to 120 s. The layout is sent in the 20-byte version 2
  format; when an older kernel rejects that format the client falls back once
  to the 16-byte version 1 layout before classifying the failure. A failure
  marks `name_sync=degraded`, warns on the module card (normal cards are
  unchanged) and makes control replies return failure even when the policy
  table itself was applied.
- **State safety**: after a failed submission (including a failed periodic
  reconciliation) the cached kernel state is treated as unknown and the
  revocation latch is released, so the next sync always re-submits. Identical
  status states are not rewritten, and `last_update_unix` only changes on a
  real applied/cleared operation.
- **Observed kernel state (GET_STATE)**: the kernel increments a 64-bit
  `generation` on every accepted commit and exposes `generation` + active
  `count` through `FGP_CMD_GET_STATE`. After each successful apply the daemon
  records the observed generation/count. The periodic check then only
  queries this state: if it matches and the count equals the desired table,
  nothing is rewritten; if it drifted (external writer, kernel reload, count
  mismatch), the daemon re-applies the desired table and records the new
  generation. While paused, the same query detects a non-empty external
  write and re-clears it. Kernels without `GET_STATE` (old `.ko`) fall back
  to the previous periodic policy rewrite, including periodically re-clearing
  while paused.
- Single-instance locking via `fgp-sync.lock`; failure to acquire the lock
  exits with an error instead of running unlocked.
- `SIGTERM`/`SIGINT` stop the daemon cleanly.

## Tests

```sh
cargo test --locked --offline
```

The unit test executable excludes the live Netlink transport. Daemon tests
inject policy, name and query callbacks. Accidental calls to production
transport functions fail the test without opening a socket.

Linux/Android builds also run inotify, descriptor-leak and memory-growth
tests. The full daemon loop test requires an Android device/emulator with a
package database. Useful device invocation:

```sh
adb shell 'cd /data/local/tmp/fgp-rust-test &&
  TMPDIR=/data/local/tmp/fgp-rust-test ./fgp-sync-tests --test-threads=1 --nocapture'
```
