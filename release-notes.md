## v0.0.22

- 修了 HMAL 检测报“系统存在未知异常 (不代表已解锁) <-02 080>”的问题。有些应用会共用同一个应用 ID（比如两个包名属于同一个 uid），之前统计隐藏应用数量时按包名各算了一次，导致 `/data/app` 目录的链接数被多扣，检测器算出来的应用数量对不上。
- 现在同一个应用 ID 不管有几个包名，对同一个调用方只算一次，目录元数据不会再被多减。
- 隐藏规则、检测逻辑和其他功能都没变，也没有新增常驻、轮询或额外的后台写入，耗电没有变化。更新后请完整重启一次（不要用软重启，不然还在跑旧的内核模块）。

English:

- Fixed HMAL reporting "系统存在未知异常 (不代表已解锁) <-02 080>" (unknown system anomaly). When two package names share one app ID, the hidden-package count used to add each name separately and over-subtract the `/data/app` link count, so the detector's numbers did not line up.
- Each hidden target app ID is now counted once per caller, so the directory metadata is no longer over-subtracted.
- Hiding rules, detection logic and other behavior are unchanged. No new background services, polling or extra writes, so battery usage is unchanged. Do a full reboot after updating (a soft reboot does not replace a loaded kernel module).
