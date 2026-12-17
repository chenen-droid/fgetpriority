# fgp-sync

Rust userspace tool that resolves HMA-OSS hidden-app rules into
`fgetpriority`'s kernel policy table and keeps it in sync. It replaces the
former C implementation while keeping the same command line.

## Build

```sh
# Android ARM64 (uses the NDK clang as linker)
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=\
  "$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android30-clang"
cargo build --locked --release --target aarch64-linux-android
```

The resulting binary is `target/aarch64-linux-android/release/fgp-sync`.
The module ZIP workflow copies it to `module/bin/fgp-sync`.

## Usage

```sh
fgp-sync [--once] [--dump] [--daemon] | --clear
```

- `--once` (default): resolve the configuration and upload the policy.
  If the configuration is missing or malformed, an empty policy is uploaded
  to revoke any stale rules.
- `--dump`: print resolved `caller target` appId pairs without uploading.
- `--daemon`: keep watching the configuration and package database, and
  re-sync on changes.
- `--clear`: upload an empty policy without reading any configuration.

## Daemon behavior

- **Non-blocking inotify**: the event loop uses `poll` with a timeout and
  never issues blocking reads, so signals, retries and periodic checks are
  never stalled. Unrelated files are filtered out; atomic replacement,
  directory replacement and queue overflow trigger a fresh watch.
- **Bounded memory**: all parsed configuration/package data is owned per
  sync cycle and dropped afterwards; file descriptors are owned by RAII.
- **Stale-table revocation**: configuration that is missing, unreadable,
  malformed or empty is confirmed after 300 ms and then clears the entire
  kernel table (fail-open). A failed clear retries after 2 s; repeated
  observations of the same invalid episode do not re-clear. Once a valid
  nonempty configuration returns, rules are applied again. Existing watches
  are kept on `hide_my_applist_*` directories even when `config.json` is
  missing, so a restored file is noticed immediately.
- Single-instance locking via `/data/adb/modules/fgetpriority/fgp-sync.lock`.
- `SIGTERM`/`SIGINT` stop the daemon cleanly.
- A 30 s periodic check catches missed events; unchanged rules are not
  re-uploaded.

## Tests

```sh
cargo test --locked --offline
```

Linux/Android builds also run inotify, descriptor-leak, memory-growth and
daemon-loop tests. Useful device invocation:

```sh
adb shell 'cd /data/local/tmp/fgp-rust-test &&
  TMPDIR=/data/local/tmp/fgp-rust-test ./fgp-sync-tests --test-threads=1 --nocapture'
```
