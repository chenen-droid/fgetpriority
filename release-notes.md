## v0.0.24

- 修复 Android 17 / 6.18 内核上加载后卡开机的问题：现在先验证当前内核的 `current` 寄存器位置和 task 结构字段偏移，验证通过后才启用 hook，不会再用错位偏移改内核代码。
- 为内核回调补齐 BTI 分支着陆垫，避免开启 BTI 的内核在校验和回调入口触发异常。
- 内核启用加入安全保护：如果验证或启用过程中设备异常重启，下一次开机不会自动再启用，系统可以正常进入桌面；点一次 Action 即可手动重试启用。
- 后台服务日志改存到模块目录（保留上一份），便于排查启用失败；没有新增后台服务、定时器或轮询。
- 修复内核启用状态的显示和诊断信息，新旧 fgp-sync 与内核模块混合使用仍兼容。

English:

- Fixed boot hangs on Android 17 / 6.18 kernels: the module now validates the running kernel's `current` register and task layout offsets before arming any hook, instead of patching kernel code with mismatched offsets.
- Added BTI branch landing pads to kernel callbacks so kernels with BTI enabled no longer fault at callback entries.
- Added a safety guard around kernel arming: if the device reboots unexpectedly while arming, the next boot skips automatic arming and reaches the home screen normally; tap Action once to retry manually.
- Daemon logs now go to the module directory (keeping the previous log) for easier troubleshooting; no new background services, timers or polling.
- Fixed kernel arming status and diagnostics; mixing old/new fgp-sync and kernel module versions remains supported.
