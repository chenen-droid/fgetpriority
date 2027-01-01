## v0.0.23

这次更新包含同步稳定性/省电优化、内核隐藏修复和查表优化：

- 同步失败后不再每 2 秒反复重试，改为 2→120 秒退避；配置变化或手动操作立即重试。
- 状态没变化时不再反复写 `fgp-sync.status`；包列表和 app 目录结果加缓存，减少后台命令调用。
- 非法包名单独跳过，不再拖累整张名字表；永久性错误不再定时重试；同步异常时卡片和 Action 显示 `⚠️同步(路径表异常)`，不再假绿勾。
- 加固模块加载、状态脚本和安装脚本；多个同版本内核候选时不再自动瞎选。
- 修复相对路径、`openat` 目录句柄、深目录 `../` 和 `LOOKUP_IN_ROOT` 绕过应用隐藏的问题；普通相对路径不误伤，失败时回退旧逻辑。
- 补齐 `/data/user_de/0` 的目录信息伪装，目录大小/块数按真实文件系统块对齐，减少被检测器看出的异常。
- 修复 root/特权进程可能沿用旧应用身份的问题，隔离进程继承行为保留。
- 内核包名查表和隐藏数量统计改用哈希/O(n)，减少持锁时间；新旧 fgp-sync/ko 混配兼容处理更稳。
- OPPO/一加/realme（ColorOS）设备点 Action 时会备份并清理系统 `debug_package` 安装记录（其他机型不受影响，不开机自动执行）。
- 没有新增内核定时器、后台线程或轮询，待机功耗不会变高。更新后请完整重启一次（软重启不会更换内核模块）。

English:

- Failed syncs now back off from 2 s to 120 s instead of retrying every 2 s; config changes and manual commands retry immediately.
- Unchanged status is no longer rewritten, and package/app-dir results are cached to avoid repeated background commands.
- Invalid package names are skipped individually, permanent errors stop retrying, and failed name/layout syncs mark the card/Action with `Sync(path table error)` instead of a false green check.
- Hardened module loading, status parsing and installer scripts; ambiguous KMI candidates are no longer auto-selected.
- Fixed relative-path, dirfd, deep `../` and `LOOKUP_IN_ROOT` bypasses of package hiding; normal relative paths keep working and failures fall back to the old logic.
- Added `/data/user_de/0` metadata coverage and aligned directory size/blocks to the filesystem block size.
- Root/privileged processes no longer keep a stale app identity; isolated-process tag inheritance is preserved.
- Kernel name lookups and hidden-count stats now use hash tables and linear passes; mixed old/new fgp-sync and ko versions are handled more safely.
- On OPPO/OnePlus/realme (ColorOS) devices, tapping Action backs up and clears the system `debug_package` install record (other devices are untouched, and nothing runs at boot).
- No new kernel timers, background threads or polling, so idle power usage does not increase. Do a full reboot after updating (a soft reboot does not replace a loaded kernel module).
