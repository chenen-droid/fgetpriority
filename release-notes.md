## v0.0.23

- 后台同步失败后不再每 2 秒反复重试，改成逐渐拉长到 120 秒；改了配置或手动操作会立刻重试，更省电。
- 状态没变化时不再反复写状态文件，包列表结果加缓存，后台少干活、少读写。
- 个别异常包名只会跳过那一个，不再拖累整张隐藏名单；同步出问题时卡片和 Action 会明确提示，不再显示假绿勾。
- 修好了模块加载、状态显示和安装脚本里的几处兼容问题；安装时遇到多个内核版本候选不会再瞎选。
- 修复用相对路径、目录句柄、深层 `../` 等方式绕过应用隐藏的问题，普通应用打开自己的文件不受影响。
- 补齐 `/data/user_de/0` 的目录信息伪装，隐藏后目录大小和块数看起来更正常，更难被检测出来。
- 修复 root/特权进程可能带着旧应用身份乱查的问题，隔离进程行为保留。
- 内核里查包名和统计隐藏数量更快，持锁时间更短；新旧 fgp-sync 和内核模块混着用也更稳。
- OPPO/一加/realme 手机点 Action 时会顺手备份并清掉系统里用 ADB 安装应用留下的记录（其它手机不受影响，也不会开机自动执行）。
- 没有新增后台服务、定时器或轮询，待机耗电不会变高。更新后请完整重启一次（软重启不会换内核模块）。

English:

- Failed background syncs no longer retry every 2 seconds; the wait grows up to 120 seconds, and config changes or manual commands retry right away. Fewer wake-ups and less battery use.
- When nothing changed, the status file is not rewritten and package results are cached, so the daemon does less work in the background.
- One bad package name is skipped instead of breaking the whole hidden-name table; if syncing fails, the card and Action say so instead of showing a false green check.
- Fixed several compatibility issues in module loading, status display and the installer; the installer no longer picks a kernel build at random.
- Fixed ways to sneak around app hiding using relative paths, directory handles or deep `../` paths, without breaking normal access to an app's own files.
- Added `/data/user_de/0` directory metadata spoofing and made hidden directory sizes/blocks look like real filesystem values, so they are harder to detect.
- Fixed root/privileged processes sometimes keeping an old app identity; isolated processes still work as before.
- Kernel package lookups and hidden-count stats are faster and hold locks for less time; mixing old/new fgp-sync and kernel module versions is safer.
- On OPPO/OnePlus/realme phones, tapping Action backs up and clears the system record left by installing apps over ADB (other phones are untouched, and nothing runs automatically at boot).
- No new background services, timers or polling, so idle battery use does not go up. Do a full reboot after updating (a soft reboot does not replace a loaded kernel module).
