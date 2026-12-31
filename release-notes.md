## v0.0.21

- 更新模块后如果没完整重启，内核里跑的还是旧版模块，以前看不出来。现在内核模块会带上自己的版本号，模块卡片和“执行”页面能直接看出内核模块是不是旧版、和安装包版本对不对得上，对不上会提示完整重启（软重启不会换内核模块）。
- 加载失败不再只显示一句“内核模块加载失败”或“无法查询内核状态”，而是直接说明原因，比如：内核开了模块签名校验、装过原版 fgetpriority 有残留、内核里已有旧版模块、Tosya 冲突、内核模块文件和安装包对不上、内核不匹配、权限不够、fgp-sync 缺失等，并给出对应处理建议。
- 安装时记录选中了哪个内核模块和它的校验值，开机加载前先核对；“执行”页面能看到最近一次加载失败的原始报错。
- 还是只在开机加载和手动点“执行”时做检查，没有新增常驻、轮询或额外的后台写入，耗电没有变化。更新后请完整重启一次。

English:

- The kernel module now reports its own version, so after an update the module card and Action screen can tell whether the running kernel module is old or does not match the installed package, and remind you to do a full reboot (a soft reboot does not replace a loaded kernel module).
- Load failures now explain the actual reason instead of a generic error: kernel module signature enforcement, leftover original fgetpriority, an old module still loaded, Tosya conflict, corrupt or mismatched ko file, kernel mismatch, missing permission, missing fgp-sync, and more, with matching advice.
- The installer records the selected ko and its checksum, and boot verifies it first; Action shows the last load error details.
- Checks still only run at boot and when Action is opened; no new background services, polling, or extra writes, so battery usage is unchanged. Do a full reboot after updating.
