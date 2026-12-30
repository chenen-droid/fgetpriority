## v0.0.19

### 中文更新日志

- 修复零宽路径防护的一个漏口：零宽/非 ASCII 字符出现在 `Android/data` 之前的路径组件里（例如 `/storage/emulated/<零宽>0/Android/data` 的目录枚举）之前不会被拦截，检测应用可以借此列出 `Android/data` 下的包名。现在这种路径也会返回 `ENOENT`；包名之后的普通非 ASCII 文件名（比如中文文件名）不受影响。

### English Changelog

- Fixed a zero-width guard gap: suspicious bytes placed before the `Android/data` component (for example listing `/storage/emulated/<ZWSP>0/Android/data`) were not blocked, letting detector apps enumerate package names under `Android/data`. Such paths now return `ENOENT`; ordinary non-ASCII file names after the package component (such as Chinese file names) keep working.

## v0.0.18

### 中文更新日志

- 隐藏已按 HMA-OSS 规则隐藏的应用的私有数据目录路径：调用方查询 `/data/data/<pkg>` 或 `/data/user/0/<pkg>` 时直接返回 `ENOENT`，与之前对 `Android/{data,obb,media}/<pkg>` 的处理保持一致，堵住原生 `/data/data` stat 探测。

这项检查只对配置了隐藏规则的调用方生效，且只在路径前缀匹配时多做一次内存查表，不新增定时器、锁或内存分配。

### English Changelog

- Hide private app data directory paths for packages hidden by HMA-OSS rules: caller lookups of `/data/data/<pkg>` or `/data/user/0/<pkg>` now return `ENOENT`, matching the existing handling of `Android/{data,obb,media}/<pkg>` and closing the native `/data/data` stat probe.

The check only runs for callers that have hiding rules, and only adds one in-memory table lookup when the path prefix matches; no timers, locks, or allocations are added.

## v0.0.17

### 中文更新日志

这一版主要是给 v0.0.16 修问题，两个症状：

- 修复部分手机装 v0.0.16 后反复重启/进桌面后重启的问题。踩到的是刷了第三方或移植系统、用了自编内核的机型（比如 5.10 内核）。原因是 v0.0.16 新加的路径检查在调用内核函数时，没有按这类内核的安全检查规则来，内核直接把它拦下并崩掉；现在改成了这类内核也认的调用方式。
- 修复零宽一直显示“布局未就绪，仅绝对路径”的问题。之前模块会把一些其实没提供结构布局信息的内核误判成有，于是一直等用户态把布局发过来，结果相对路径的隐藏和零宽检查没开起来。现在会先确认内核真的有布局信息才用，没有就用模块自带的通用布局，正常应该恢复成“✅ 零宽 热补丁模式”，相对路径也能正常检查。

另外把内核布局的读取和更新改稳了：用户态读到的真实布局可以覆盖模块之前的猜测，而且不会读到改到一半的数据。

说明：本模块负责系统 `getpriority` 结果隐藏和共享存储路径隐藏；通过系统安装服务（PackageInstaller）等其他系统接口进行的探测，不在本模块的处理范围内。

### English Changelog

This release fixes two issues from v0.0.16.

- Fixed boot loops / reboots after reaching the launcher on some phones running ported ROMs or custom kernels (such as 5.10 kernels). The new path checks called kernel functions in a way that those kernels' CFI checks rejected; they now use calls those kernels accept.
- Fixed the zero-width status staying at "layout missing, absolute paths only". The module mistook kernels without real struct layout information for kernels with it, so it kept waiting for a layout from userspace and skipped relative-path checks. It now uses the kernel layout only when it actually exists, otherwise it falls back to the built-in generic layout. The status should return to normal and relative-path hiding should work again.

Also made layout updates safer: the real layout reported by userspace can replace the module's earlier guess, and readers never see a half-updated layout.

Note: this module handles system `getpriority` result hiding and shared-storage path hiding. Probes through other system interfaces, such as the system PackageInstaller service, are outside this module's scope.
