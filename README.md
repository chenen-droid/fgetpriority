## fgetpriority-next

> **Modified fork**: This repository is a modified fork of
> [aerath-stuff/fgetpriority](https://github.com/aerath-stuff/fgetpriority),
> modified by [chenen-droid](https://github.com/chenen-droid) in 2026 under GPL-2.0.

A small LKM for getpriority hiding, forked with HMA-OSS rule synchronization.

## How to use?

Install the module and reboot. The module card shows the last observed kernel
and HMA-OSS sync status. The numbers count scoped app configurations and
caller/target appId pairs. A green kernel check means the kernel answered
the state query. A warning can also mean that an older kernel lacks this query.

Refresh the module list to see changes. Tap **Action** to check the daemon
and kernel table live and view the latest recorded sync. This read-only
check skips package enumeration. For a fresh comparison with the current
configuration, run `fgp-sync --status` as root.
The card and Action use Chinese for Chinese system locales and English otherwise.

## Credits

- [backslashxx](https://github.com/backslashxx) - Initial project owner
- [KodateMitsuru](https://github.com/KodateMitsuru) - LKM installation script and other indirect contributions
- [chenen-droid](https://github.com/chenen-droid) - Maintainer of this fork
