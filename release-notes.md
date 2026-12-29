## v0.0.16

### 中文更新日志

这次更新主要是让隐藏应用在共享存储里也藏得住，同时把耗电和同步稳定性控制好。

- 隐藏更彻底：当你用 HMA-OSS 对某个应用隐藏了另一个应用后，被隐藏应用的 `Android/data`、`Android/obb`、`Android/media` 文件夹在调用方看来也会直接“不存在”。以前只能挡住带特殊字符的路径，现在普通路径（包括大小写不同的写法和多余斜杠、`.`/`..` 之类的绕路写法）也会返回“不存在”，Duck Detector 的 FUSE stat 探测不会再看到这些目录。
- 更省电、更快：普通应用访问自己的私有目录时，新的路径检查基本不增加开销；只有真正的共享存储路径才会多做检查。
- 同步更稳：开机时如果隐藏规则相关的数据偶尔下发失败，会自动重试并逐步延长间隔，成功后立刻停止；空闲时不会多唤醒，耗电和以前一样。
- 修复了热补丁跳板页在恢复时没有释放的小内存泄漏。

说明：本模块负责系统 `getpriority` 结果隐藏和共享存储路径隐藏；通过系统安装服务（PackageInstaller）等其他系统接口进行的探测，不在本模块的处理范围内。

### English Changelog

This update keeps hidden apps hidden in shared storage as well, while keeping power use and sync reliability under control.

- Better hiding: when HMA-OSS hides one app from another, the hidden app's `Android/data`, `Android/obb`, and `Android/media` folders now look absent to the caller. Previously only paths containing special characters were blocked; ordinary paths (including different letter cases, repeated slashes, and `.`/`..` tricks) now also return "not found", so Duck Detector's FUSE stat probe no longer sees those directories.
- Lighter and faster: apps looking up paths in their own private storage barely pay any extra cost; only real shared-storage paths get the extra check.
- More reliable sync: if the data needed for hiding rules fails to upload at boot, it is retried automatically with increasing delays and stops as soon as it succeeds. Idle wakeups are unchanged, so power use stays the same.
- Fixed a small memory leak where the hot-patch trampoline page was not released on restore.

Note: this module handles system `getpriority` result hiding and shared-storage path hiding. Probes through other system interfaces, such as the system PackageInstaller service, are outside this module's scope.
