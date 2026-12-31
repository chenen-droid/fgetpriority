## v0.0.19

- 隐藏应用的目录藏得更全了：除了原来的 `/data/data`、`/data/user/0`、`Android/data` 等位置，现在 `/data/user_de/<用户>/<包名>`、`/data/misc/profiles/cur/<用户>/<包名>`、`/data/misc/profiles/ref/<包名>` 也会按 HMA-OSS 规则当成不存在；双开/多用户（比如 `user/10`）的 `/data/user/<用户>/<包名>` 也一并覆盖。
- 修了 `/data/app` 和 `/data/user/0` 两个目录“露馅”的问题：有些检测器会查这两个目录的链接数、大小、块数，算出设备里一共有多少应用，再和它能看到的应用列表对比，多出来的就是被隐藏的。现在配了隐藏规则的应用去查这两个目录，拿到的数值会像被隐藏的应用根本不存在一样减掉。实测 HMAL 检测从“存在隐藏应用列表行为”变成了“未发现隐藏应用列表行为”。
- 只对配了隐藏规则的应用生效，没规则的应用、可见应用和系统进程都不受影响；没有新增后台常驻，平时基本不额外耗电。更新后需要重启一次。

English:

- Hidden package directories are covered more completely: `/data/user_de/<user>/<pkg>`, `/data/misc/profiles/cur/<user>/<pkg>` and `/data/misc/profiles/ref/<pkg>` are now hidden according to HMA-OSS rules, and `/data/user/<user>/<pkg>` also works for secondary users.
- Fixed directory metadata leaks on `/data/app` and `/data/user/0`: for callers with hiding rules, st_nlink, st_size and st_blocks are adjusted as if the hidden packages' directories did not exist, so detectors can no longer estimate the hidden app count from them. HMAL detection now reports no hidden app list behavior on the tested device.
- Apps without hiding rules, visible packages and system processes are unaffected. No new background process and no noticeable battery impact. Reboot once after updating.
