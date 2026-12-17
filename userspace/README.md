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
fgp-sync [--once] [--dump] [--daemon] | --clear
```

`--once`, `--dump`, `--daemon` and `--clear` are mutually exclusive modes;
combining them exits with a usage error. With no mode flag, `--once` is the
default.

- `--once`: resolve the configuration and upload the policy. If the
  configuration is missing or malformed, an empty policy is uploaded to
  revoke any stale rules.
- `--dump`: read-only; print resolved `caller target` appId pairs without
  uploading or clearing anything.
- `--daemon`: keep watching the configuration and package database, and
  re-sync on changes.
- `--clear`: upload an empty policy without reading any configuration.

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

A failed clear or submission retries after 2 s. Repeated observations of the
same invalid episode do not re-clear until a valid configuration returns.

## Daemon behavior

- **Non-blocking inotify**: the event loop uses `poll` with a timeout and
  never issues blocking reads. Unrelated files are filtered out; atomic
  replacement, directory replacement and queue overflow trigger a fresh
  watch. Watch registration failures are logged. If inotify cannot be
  initialized, the daemon still performs the initial check and periodic
  checks instead of skipping revocation.
- **Bounded resources**: parsed data is owned per sync cycle and dropped
  afterwards; file descriptors are owned by RAII. Policy building stops once
  the unique pair count exceeds the kernel limit (`262144` pairs).
- **State safety**: after a failed submission the cached kernel state is
  treated as unknown so the next successful sync always re-submits. A 30 s
  periodic reconciliation re-applies the last desired table so external
  `--clear`/`--once` runs cannot leave the daemon's view diverged.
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
