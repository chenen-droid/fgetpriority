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
fgp-sync [--once | --dump | --daemon | --clear]
```

The four modes are mutually exclusive; combining them exits with status 2.
With no mode flag, `--once` is the default.

- `--once`: resolve the configuration and upload the policy. Missing,
  malformed or empty configurations are confirmed after 300 ms before an
  empty policy is uploaded to revoke stale rules.
- `--dump`: read-only; print resolved `caller target` appId pairs without
  uploading, clearing or waiting for confirmation.
- `--daemon`: keep watching the configuration and package database, and
  re-sync on changes.
- `--clear`: **one-shot** upload of an empty policy without reading any
  configuration. It is not a permanent off switch while a daemon is
  running: a running daemon's 30 s reconciliation will restore the policy
  resolved from a valid configuration (or re-clear while the configuration
  is invalid). Stop the daemon first if the table must stay cleared.

### Exit status

- `--once`: 0 when the kernel table was updated successfully, including a
  fail-open clear for a missing/malformed/empty configuration; 1 when
  resolution, upload or clearing failed; 2 for usage errors.
- `--dump`: 0 only when the configuration resolved successfully; 1 otherwise.
- `--clear`: 0 when the empty table was accepted; 1 otherwise.
- `--daemon`: 0 when an existing instance already holds the lock; 1 on lock
  or fatal errors.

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
- **State safety**: after a failed submission (including a failed periodic
  reconciliation) the cached kernel state is treated as unknown and the
  revocation latch is released, so the next sync—and the 2 s retry—always
  re-submits. The 30 s periodic reconciliation re-applies the last desired
  table so external `--clear`/`--once` runs cannot leave the daemon's view
  diverged.
- Single-instance locking via `/data/adb/modules/fgetpriority/fgp-sync.lock`;
  failure to acquire the lock exits with an error instead of running unlocked.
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
