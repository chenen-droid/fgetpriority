## v0.0.15

### 中文更新日志

本次更新为没有 BTF 的非 RANDSTRUCT 内核增加天然结构体布局回退，修复 Android 12 / 5.10 等设备执行页显示 `⚠️ 零宽  热补丁模式（布局未就绪，仅绝对路径）` 的问题。

- 内核：当内核未启用 RANDSTRUCT 且缺少 `/sys/kernel/btf/vmlinux` 时，自动使用编译期计算的天然布局偏移（`nd_dentry=8`、`nd_flags=56`、`d_parent=24`），标记布局就绪，相对路径基路径检查与 `openat2 LOOKUP_IN_ROOT` 一并生效。
- 内核：启用 RANDSTRUCT 的内核不会猜测偏移，仍然要求 BTF；缺少 BTF 时保持「⚠️零宽」提示。
- 内核：模块与内核文本超出 arm64 分支 ±128MB 范围时，零宽 raw 热补丁自动在内核附近分配一页共享跳板（near-island veneer），全部调用点经 `stop_machine` 原子批量发布；0 宽 raw 热补丁继续可用，跳板或内部符号不可用时再退回 kprobe 生效。
- 内核：使用天然布局回退时会在 `dmesg` 输出 `zwc: natural layout ready (randstruct disabled)`，便于排查。
- 模块卡片与执行页：无 BTF 的非 RANDSTRUCT 内核（如 Android 12 5.10）现在显示 `✅零宽` 与 `✅ 零宽  热补丁模式`。
- 模块：修复模块已加载且自隐藏、更新后 `.loaded_boot` 标记丢失时，再次执行 `service.sh` 误报「内核模块加载失败」的问题。
- 模块：修复 vendor 内核的 `uname -r` 不含 `android12/android13/android14` 分支名时（如 `5.10.233-gki-...`），5.10 / 5.15 可能选错 KMI 导致内核模块加载失败的问题；现在优先通过 KernelSU 查询实际 KMI，再回退到按内核版本匹配。

### English Changelog

This update adds a natural struct layout fallback for non-RANDSTRUCT kernels without BTF, fixing the `⚠️ Zero-width  Raw hook (layout missing, absolute paths only)` warning on Android 12 / 5.10 devices.

- Kernel: when RANDSTRUCT is disabled and `/sys/kernel/btf/vmlinux` is unavailable, the guard now uses compile-time natural offsets (`nd_dentry=8`, `nd_flags=56`, `d_parent=24`) and marks the layout ready, enabling relative base-path checks and `openat2 LOOKUP_IN_ROOT`.
- Kernel: RANDSTRUCT kernels never guess offsets and still require BTF; without BTF they keep the zero-width warning state.
- Kernel: when the module and kernel text are more than the arm64 ±128MB branch range apart, the zero-width raw hook now allocates one shared near-island veneer page close to the kernel and publishes all call sites atomically via `stop_machine`; raw mode stays active and kprobe remains the fallback when the island or internal symbols are unavailable.
- Kernel: the fallback logs `zwc: natural layout ready (randstruct disabled)` in `dmesg` for diagnostics.
- Module card and Action page: non-RANDSTRUCT kernels without BTF (such as Android 12 5.10) now show `✅Zero-width` and `✅ Zero-width  Raw hook`.
- Module: fixed a false "Kernel module failed to load" report when `service.sh` runs again after the module is already loaded (self-hidden from `lsmod`, and the update dropped the `.loaded_boot` marker).
- Module: fixed wrong KMI selection on vendor kernels whose `uname -r` omits the `android12/android13/android14` branch (e.g. `5.10.233-gki-...`), which could pick the wrong 5.10 / 5.15 module and fail to load; KernelSU is now queried for the actual KMI first, with kernel-version matching as fallback.
