## v0.0.18

- 隐藏应用的数据目录也藏起来了：以前只挡 `Android/data`、`Android/obb`、`Android/media`，现在按 HMA-OSS 规则隐藏的应用，对方查 `/data/data/<包名>` 和 `/data/user/0/<包名>` 时也会直接当作不存在，检测应用没法再用 stat 判断你装没装这个包。
- 修了一种绕过零宽防护的列目录方法：有些检测器会在路径前面插零宽字符，再直接列 `Android/data` 目录（比如小骨检测的“强力扫描”），现在这种路径也会被拦掉；普通中文文件名不受影响。

这些检查只对配了隐藏规则的应用或带异常字符的路径生效，不会常驻后台，平时用起来基本不额外耗电。更新后需要重启一次。

English:

- Hidden apps' private data folders are hidden too: for packages hidden by HMA-OSS rules, lookups of `/data/data/<pkg>` and `/data/user/0/<pkg>` now report "not found", matching the existing Android/data, Android/obb and Android/media handling.
- Fixed a zero-width bypass that could list the `Android/data` folder directly by placing a zero-width character earlier in the path (as used by some detectors). Normal Chinese file names are unaffected.

These checks only run for apps with hiding rules or paths with unusual characters, with no background tasks and no noticeable battery cost. Reboot once after updating.
