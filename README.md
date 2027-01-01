## fgetpriority-next

这是 [aerath-stuff/fgetpriority](https://github.com/aerath-stuff/fgetpriority) 的修改版，由 [chenen-droid](https://github.com/chenen-droid) 在 2026 年基于 GPL-2.0 维护。

一个很小的内核模块：按 HMA-OSS 的规则隐藏跨应用的 `getpriority` 查询结果，挡住路径方式的"这个包装没装"探测，并拦掉带零宽字符的路径绕过。

## 它做什么

- 按 HMA-OSS 规则隐藏其他应用的 `getpriority` / `setpriority` / `ioprio_*` 结果。规则由守护进程（`fgp-sync`）通过 netlink 同步进内核。
- 如果调用方有隐藏某个包的规则，那么它查 `Android/{data,obb,media}/<pkg>`、`/data/data/<pkg>`、`/data/user/0/<pkg>` 时直接返回 `ENOENT`，让别的应用没法靠直接的 `stat` 或路径访问判断这个包装没装。内核拦的是直接 `stat`/路径访问；直接用 `getdents64` 系统调用列目录不在内核过滤范围，常规 `readdir`/`File.list` 的隐藏由 HMA-OSS 负责。
- 零宽字符防护：普通 app 查路径时，只要 `Android/{data,obb,media}` 相关的路径里混了零宽或其他非 ASCII 字符（包括在路径前段插零宽再列 `Android/data`），就直接返回 `ENOENT`。
- 路径检查和零宽防护都挂在 `link_path_walk` 上，用 raw 热补丁替换；只有热补丁打不了时才退回 kprobe。内核模块本身没有定时器，也没有后台唤醒，支持 Android 12–17（内核 5.10–6.18）的标准 GKI 内核。结构体偏移优先从 `/sys/kernel/btf/vmlinux` 读取；内核没开 RANDSTRUCT 但缺 BTF 时用内置的通用布局，开了 RANDSTRUCT 就必须有 BTF。

## 怎么用

**装之前先卸载或停用 FuseHide、FuseFixer 这类同样处理 MediaProvider/FUSE 零宽的模块**，免得重复挂钩子或冲突。刷入模块 zip 后重启；以后更新模块也要重启才会加载新的内核模块。

模块卡片会显示最近看到的内核、同步和零宽状态，例如：

```
[✅内核 · ✅同步 · ✅零宽] HMA-OSS
98 个应用 · 91 对规则
```

数字分别是配了规则的应用数和（调用方 → 目标）规则对数。绿色勾表示内核正常返回了状态查询；旧内核没有这个查询时会显示警告。

零宽状态：

- `✅零宽`：raw 热补丁生效，基路径布局也准备好了
- `⚠️零宽`：raw 热补丁生效但布局没准备好，或者正在用 kprobe 兜底
- `❌零宽`：零宽防护不可用或没开

刷新模块列表就能看到新状态。点 **Action** 可以实时查看守护进程、内核规则表和零宽模式（只读，不会枚举应用包）。想看和最新配置的对比，用 root 执行 `/data/adb/modules/fgetpriority-next/bin/fgp-sync --status`，会多打印一行 `zero_width: <模式> (layout ...)`。卡片和 Action 会按系统语言显示中文或英文。

在 OPPO / 一加 / realme（ColorOS）设备上，点 **Action** 时如果检测到系统里存在用 ADB/pm 安装应用留下的 `debug_package` 记录，会先备份到 `/data/adb/modules/fgetpriority-next/.debug_package.bak`，再清空这条记录（Duck Detector 等检测器会拿它和可见应用列表对照，对不上就会报警告）；其它机型不会碰这个设置，也不会自动在开机时执行。备份只在第一次清理时生成，恢复可执行 `settings put secure debug_package "$(cat /data/adb/modules/fgetpriority-next/.debug_package.bak)"`。

## 支持的内核和自己编译

预编译的模块包覆盖 Android 12–17 的标准 GKI 内核（`android12-5.10` 到 `android17-6.18`，Linux 5.10–6.18）。

5.10 以下（4.14 / 4.19 / 5.4）的内核、非 GKI 内核、厂商改过的内核都不在预编译和 GitHub Actions 范围里，需要自己对着内核源码编译模块。编译、取符号 CRC、老内核兼容、打包和验证的步骤都在 [docs/build.md](docs/build.md)。

## 致谢

- [backslashxx](https://github.com/backslashxx) - 项目最初作者
- [KodateMitsuru](https://github.com/KodateMitsuru) - LKM 安装脚本等间接贡献
- [chenen-droid](https://github.com/chenen-droid) - 本 fork 维护者
