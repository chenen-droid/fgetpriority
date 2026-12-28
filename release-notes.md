## v0.0.12

### 中文更新日志

本次更新为内核新增零宽字符路径防护，解决存储目录 `Android/data`、`Android/obb`、`Android/media` 下利用零宽字符（Default_Ignorable 码点）绕过 FUSE 路径检查、探测包名存在性的问题。

- 内核：对普通应用的路径查找新增零宽字符拦截，`Android/{data,obb,media}/<pkg>` 这几段中出现非 ASCII / 零宽字符时统一返回 `ENOENT`，不会产生 `EACCES`/`EEXIST` 之类的存在性旁路。
- 内核：通过 `link_path_walk` 的 raw 分支热补丁实现，无额外定时器或后台唤醒；raw 补丁不可用时自动退回 kprobe 兜底。兼容 Android 12–17（5.10–6.18）的 8 个 KMI，结构体字段偏移通过 `/sys/kernel/btf/vmlinux` 动态解析。
- 模块卡片与执行页新增「零宽」状态：卡片显示 `✅零宽` / `⚠️零宽` / `❌零宽`，执行页和 `fgp-sync --status` 可查看当前是热补丁模式（raw）、kprobe 兼容模式还是未启用。
- 建议先卸载或禁用 **FuseHide、FuseFixer**（以及同类 MediaProvider/FUSE 零宽修复模块）再使用本模块，避免重复 hook 或冲突；安装或更新后需要重启一次生效。
- 首次安装后如果卡片里的「零宽」显示为警告，可查看执行页或 `dmesg | grep zwc` 确认模式。

### English Changelog

This update adds a kernel-side zero-width character path guard, closing the storage path bypass where Default_Ignorable code points in `Android/data`, `Android/obb`, or `Android/media` could bypass FUSE path checks and leak whether a package directory exists.

- Kernel: path lookups from untrusted apps now return `ENOENT` when any of the `Android/{data,obb,media}/<pkg>` components contains non-ASCII or zero-width characters, avoiding `EACCES`/`EEXIST` existence oracles.
- Kernel: implemented as a raw branch hook on `link_path_walk` with no extra timers or background wakeups; it automatically falls back to a kprobe if raw patching is unavailable. Supports all 8 KMIs from Android 12 to Android 17 (5.10–6.18), resolving struct offsets dynamically from `/sys/kernel/btf/vmlinux`.
- Module card and Action page now show a **Zero-width** status: the card uses `✅零宽` / `⚠️零宽` / `❌零宽`, while the Action page and `fgp-sync --status` report whether raw hook mode, kprobe fallback mode, or disabled state is active.
- **Uninstall or disable FuseHide / FuseFixer** (and similar MediaProvider/FUSE zero-width fix modules) before using this module to avoid duplicate hooks or conflicts. A reboot is required after installing or updating.
- If the card shows a zero-width warning after installation, check the Action page or run `dmesg | grep zwc` to confirm the active mode.
