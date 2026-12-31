## v0.0.20

- 修了 v0.0.19 里目录大小算歪的问题。之前给 `/data/app`、`/data/user/0` 调小目录大小时，会先四舍五入再按 4096 取整、最少给 4096，目录本来就小的机型（比如 `/data/app` 只有 8192 字节）会被压得比例对不上，检测器可能直接报“未知异常”或者看出不对劲。
- 现在改成老老实实按比例算：隐藏了几个应用，目录的链接数、大小、占用块数就按同样的比例缩小并四舍五入，不再卡 4096 对齐和下限，大小和条目数的比例跟没隐藏时基本一致。
- 顺手修了一个小边界：如果把目录里的应用全隐藏了，占用的块数没清零的问题。
- 还是只对配了隐藏规则的应用生效，平时耗电没有变化。安装后完整重启一次（不要用软重启，不然可能还在跑旧的内核模块）。

English:

- Fixed the directory size calculation from v0.0.19. Shrinking `/data/app` and `/data/user/0` used to round down to a multiple of 4096 with a minimum of 4096, which distorted the size/entries ratio on devices with small directories and could make detectors report an error or notice something wrong.
- Sizes, link counts and block counts are now scaled proportionally and rounded to the nearest integer, with no page alignment or minimum 4096 clamp, so the ratio stays close to the unmodified directory.
- Also fixed the edge case where block count was not zeroed when all entries were hidden.
- Still only affects callers with hiding rules; no noticeable battery impact. Do a full reboot after updating (not a soft reboot, or the old kernel module may still be running).
