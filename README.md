## fgetpriority-next

> **Modified fork**: This repository is a modified fork of
> [aerath-stuff/fgetpriority](https://github.com/aerath-stuff/fgetpriority),
> modified by [chenen-droid](https://github.com/chenen-droid) in 2026 under GPL-2.0.

A small LKM for getpriority hiding and zero-width storage path protection,
forked with HMA-OSS rule synchronization.

## Features

- Hide cross-app `getpriority` / `setpriority` / `ioprio_*` results according
  to HMA-OSS rules, synced from the daemon over generic netlink.
- Hide ordinary `Android/{data,obb,media}/<pkg>`, `/data/data/<pkg>` and
  `/data/user/0/<pkg>` path lookups with `ENOENT` when the caller has an
  HMA-OSS rule hiding that package, closing the FUSE `stat` and native
  `/data/data` `stat` package-existence checks.
- Kernel-side zero-width character (Default_Ignorable code point) path guard:
  untrusted app lookups containing non-ASCII or zero-width characters in the
  `Android/{data,obb,media}/<pkg>` components, or in a path prefix leading to
  the `Android/{data,obb,media}` directory, return `ENOENT` instead of
  exposing package-directory existence through FUSE/casefold differences.
- The zero-width guard hooks `link_path_walk` with raw branch patching and
  falls back to a kprobe only when raw patching is unavailable. It adds no
  timers or background wakeups, works across the Android 12–17 KMIs
  (5.10–6.18), and resolves struct offsets dynamically from
  `/sys/kernel/btf/vmlinux`. On kernels built without RANDSTRUCT where BTF is
  unavailable (such as Android 12 5.10 GKI), it uses the natural struct
  layout instead; randomized kernels still require BTF.

## How to use?

**Uninstall or disable FuseHide, FuseFixer, and similar MediaProvider/FUSE
zero-width fix modules before using this module** to avoid duplicate hooks or
conflicts. Install the module zip and reboot; updates also require a reboot
to load the new kernel module.

The module card shows the last observed kernel, HMA-OSS sync, and zero-width
guard status, for example:

```
[✅内核 · ✅同步 · ✅零宽] HMA-OSS
98 个应用 · 91 对规则
```

The numbers count scoped app configurations and caller/target appId pairs.
A green kernel check means the kernel answered the state query. A warning can
also mean that an older kernel lacks this query.

Zero-width status badges:

- `✅零宽`: raw branch hook active and base-path layout ready
- `⚠️零宽`: raw hook without base-path layout, or kprobe fallback active
- `❌零宽`: zero-width guard unavailable or not enabled

Refresh the module list to see changes. Tap **Action** to check the daemon,
kernel table, and zero-width mode live and view the latest recorded sync:
the zero-width line reports raw hook mode, kprobe fallback mode, disabled
state, or an unavailable layout. This read-only check skips package
enumeration. For a fresh comparison with the current configuration, run
`fgp-sync --status` as root; it also prints `zero_width: <mode> (layout ...)`.
The card and Action use Chinese for Chinese system locales and English otherwise.

## Kernel support and custom builds

Prebuilt module zips cover standard GKI kernels with the Android 12–17 KMIs
(`android12-5.10` through `android17-6.18`, Linux 5.10–6.18).

**Kernels below 5.10 (4.14 / 4.19 / 5.4), and non-GKI or vendor-modified
kernels, are not included in the prebuilt releases and GitHub Actions matrix.
You need to compile the kernel module yourself against your kernel.** The
detailed build guide, including kernel source/Image handling, symbol CRC
extraction, legacy kernel compatibility notes, packaging, and verification,
is at [docs/build.md](docs/build.md) (written in Chinese).

## Credits

- [backslashxx](https://github.com/backslashxx) - Initial project owner
- [KodateMitsuru](https://github.com/KodateMitsuru) - LKM installation script and other indirect contributions
- [chenen-droid](https://github.com/chenen-droid) - Maintainer of this fork
