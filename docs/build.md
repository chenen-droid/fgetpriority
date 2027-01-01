# fgetpriority 多版本 / 非 GKI 内核 ko 构建指南

> 适用于 4.14 / 4.19 / 5.4 等 **5.10 以下内核**，以及厂商魔改 / 非标准 GKI 内核。标准的 GKI 5.10–6.18（`android12-5.10` … `android17-6.18` 八个 KMI）直接使用 Release 预编译模块或仓库 GitHub Actions 即可，不需要按本文自行构建。
>
> 本文记录在不改动主仓库源码的前提下，为其他内核生成可安装模块 zip 的流程。
>
> 已验证实例：红米 K40（`4.19.325-Ikun-KirinNova`）、红米 Note 12 Pro+（`4.19.191-g24709ea0ff4a`）。两者都只通过了构建与静态校验，**尚未在对应真机验证**。

---

## 0. 先判断走哪条路

模块 zip 中只有 `ko/` 是设备相关的；`bin/fgp-sync` 与模块脚本是通用的，但 **v0.0.13 起 `bin/fgp-sync` 与 `ko` 必须同版本配套**（零宽守卫的结构体偏移由 userspace 通过 BTF 下发），打包时请从同一版本的 Release 取 `bin/`。

**先向设备方收集：**

1. 完整 `uname -r`（如 `4.19.325-Ikun-KirinNova`，注意大小写）
2. 机型/代号、Android 版本、是否自定义内核（ROM/内核名）
3. 内核源码仓库/分支/tag，或 `/proc/config.gz`，或目标内核 boot.img / AnyKernel zip
4. 是否已 root（KernelSU/Magisk）、能否重启验证

**决策树：**

| 目标内核 | 走法 |
|---|---|
| `5.10` / `5.15` / `6.1` / `6.6` / `6.12` / `6.18` 且是标准 GKI KMI | 直接用仓库已有 GitHub Actions + DDK 镜像（`android12-5.10` … `android17-6.18`），无需自定义构建 |
| 其他版本或非 GKI（4.14 / 4.19 / 5.4 / 厂商魔改 5.10+ 等） | 下面方案 A / B / C 三选一 |

**关键配置检查**（来自 defconfig / Image config / `/proc/config.gz`）：
`CONFIG_KALLSYMS_ALL=y`（必须）、`CONFIG_MODVERSIONS`（有则要处理 CRC，多数 Android 内核为 y）、`CONFIG_PREEMPT=y`、`CONFIG_MODULE_UNLOAD=y`、`CONFIG_THREAD_INFO_IN_TASK=y`（arm64 4.19+ 有）、是否 `CONFIG_CFI_CLANG=y`、`CONFIG_MODULE_FORCE_LOAD`。

---

## 1. 三种自定义构建策略

### 方案 A：源码自带完整构建脚本（最稳，最慢）

适用：内核仓库自带完整构建脚本（如 `KirinNova/android_kernel_xiaomi_sm8250` 的 `build_kernel.sh` + 指定 clang）。

1. checkout 对应分支/commit
2. 装依赖（`bc bison build-essential ccache curl flex gawk git gnupg gperf imagemagick libncurses-dev lib32z1-dev lz4 libsdl1.2-compat-dev libssl-dev libxml2 libxml2-utils lzop rsync schedtool squashfs-tools xsltproc zip zlib1g-dev python3 dwarves libelf-dev lld llvm`）
3. 下载仓库指定的 clang（如 K40 内核为 ZyC clang 16.0.6）
4. 把版本号改成目标 `uname -r`（`EXTRAVERSION` / `CONFIG_LOCALVERSION` / 去掉 `LOCALVERSION_AUTO`，必要时清空 `scripts/setlocalversion`）
5. 跑其完整构建脚本生成 `out_xxx` + `Module.symvers`
6. 用它外部编我们的模块：
   ```bash
   make -C <KSRC> O=<OUT> M=<fgp>/kernel CONFIG_FGETPRIORITY=m modules
   ```

缺点：冷编译完整内核极慢（2 核 runner 30 分钟以上未完成，K40 实例最终放弃这条路）。

### 方案 B：源码 + 目标内核 Image 提取符号 CRC（推荐，约 3 分钟）

适用：能拿到目标内核发布 Image（AnyKernel zip 里的 `Image`）且源码可 configure。

1. 下载源码和目标 Image；用 Image 提取 vermagic、config（可选）、`__ksymtab`/`__kcrctab` 生成 `Module.symvers`（见第 2 节）。
2. 只跑配置不编内核：复制内核源码自带的 `build_kernel.sh` 为 `build_kernel_lite.sh`，把真正执行编译的 `    make "${MAKE_OPTS[@]}"` 替换为 `    echo "[lite] configured"; exit 0`，执行 `./build_kernel_lite.sh <device> ksu miui`。
3. `make -C <KSRC> O=<OUT> ARCH=arm64 modules_prepare`
4. 把 `Module.symvers` 拷到 `<OUT>/Module.symvers`
5. 外部编译模块：
   ```bash
   make -C <KSRC> O=<OUT> M=<fgp>/kernel \
     ARCH=arm64 SUBARCH=arm64 LLVM=1 LLVM_IAS=1 CC=clang HOSTCC=clang \
     CROSS_COMPILE=aarch64-linux-gnu- CROSS_COMPILE_ARM32=arm-linux-gnueabi- \
     CONFIG_FGETPRIORITY=m EXTRA_CFLAGS="-w" modules
   ```

K40 最终产物 `4.19_arm64_fgetpriority.ko` 的 40 条 `__versions` CRC 与 Image 提取结果完全一致。

### 方案 C：公开源码 ABI 代理（目标源码/Image 未公开时）

适用：厂商只公开旧分支（如 `ruby-s-oss`），新系统内核仍是同系列 4.19/5.4，只换了构建 hash。

1. 下载最接近的公开源码分支（如 `ruby-s-oss` tar.gz）+ defconfig（`ruby_user_defconfig`）
2. 配置：
   ```bash
   <KSRC>/scripts/config --file <OUT>/.config --disable CONFIG_LOCALVERSION_AUTO
   <KSRC>/scripts/config --file <OUT>/.config --set-str CONFIG_LOCALVERSION "-g<目标hash>"
   <KSRC>/scripts/config --file <OUT>/.config --enable CONFIG_MODVERSIONS
   <KSRC>/scripts/config --file <OUT>/.config --enable CONFIG_MODULE_UNLOAD
   make -C <KSRC> O=<OUT> <defconfig>
   make -C <KSRC> O=<OUT> olddefconfig
   make -C <KSRC> O=<OUT> modules_prepare
   ```
3. 编译时传 `KCFLAGS="-include <兼容头>"`、`KBUILD_MODPOST_WARN=1`，按第 4 节打 4.19/版本兼容补丁
4. 把最终 ko 的 `__versions` 换成单个不匹配任何符号的占位项（见 4.2），避免依赖未知 CRC
5. 用社区同机型参考模块的 DWARF 对比 `task_struct` 偏移验证 ABI（见第 6 节）

**风险**：ABI 近似，必须标注未真机验证；失败时让对方提供 `uname -r`、`/proc/config.gz`、`dmesg | grep fgetpriority`、insmod/ksud 输出。

---

## 2. 从内核 Image 提取 vermagic / config / 符号 CRC

### 2.1 AnyKernel zip

一般包含 `kernels/<os>/Image`（raw arm64 Image），解压出来。

### 2.2 vermagic / 版本串

```python
data = open("Image", "rb").read()
idx = data.find(b"mod_unload")
print(data[idx-40:idx+60])
# 例：4.19.325-Ikun-KirinNova SMP preempt mod_unload modversions aarch64
```

- 启用 `CONFIG_MODVERSIONS` 且模块带 `__versions` 时，内核 `same_magic()` 只比较第一个空格后的 flags，不严格要求版本 token；但生成的 ko vermagic 仍建议写目标 `uname -r`。
- 无 `CONFIG_MODVERSIONS`（或 `__versions` 不存在）时，**vermagic 必须和目标内核完全逐字一致**。
- 设备 `uname -r` 是准的，注意大小写（如 `Ikun-KirinNova` 不是 `lkun-kirinNova`）。

### 2.3 Image 内嵌 config

找 `IKCFG_ST`，其后 8 字节开始 gzip，到 `IKCFG_ED` 结束：

```python
import gzip
a = data.find(b"IKCFG_ST"); b = data.find(b"IKCFG_ED")
cfg = gzip.decompress(data[a+8:b])
```

注意：K40 的 Image 内嵌的是旧 4.19.236/`IMMENSITY-X` 配置（看文件头 `# Linux/arm64 <版本> Kernel Configuration` 可知），只能参考；构建配置要用源码 + defconfig 重新生成。

### 2.4 用 vmlinux-to-elf + `__ksymtab`/`__kcrctab` 生成 Module.symvers

```bash
python -m pip install --target <workdir>/v2e --no-deps vmlinux-to-elf
python -m pip install --target <workdir>/v2e lz4 "zstandard>=0.25.0" peewee
PYTHONPATH=<workdir>/v2e <workdir>/v2e/bin/vmlinux-to-elf Image vmlinux.elf
llvm-nm vmlinux.elf > syms.txt
```

（网络需要代理时给 pip 加 `--proxy`。）

在 `syms.txt` 找 `__start___ksymtab` / `__stop___ksymtab`、`__start___ksymtab_gpl` / `__stop___ksymtab_gpl`、`__start___kcrctab` / `__stop___kcrctab`、`__start___kcrctab_gpl` / `__stop___kcrctab_gpl`。

- 4.x / 5.x（`CONFIG_HAVE_ARCH_PREL32_RELOCATIONS`）：`struct kernel_symbol` 为 2 个 s32（value_off, name_off），8 字节；名字地址 `entry+4+name_off`；CRC 在对应 `__kcrctab` 同索引的 4 字节。
- 6.x 若引入 namespace_offset 则为 3 个 s32（12 字节），以目标源码 `include/linux/export.h` 为准。
- 非 PREL32 的老内核：`struct kernel_symbol` 是指针数组（value, name），按目标头文件解析。
- 若 `CONFIG_MODULE_REL_CRCS`：CRC 也是相对值；优先直接全量编译拿 `out/Module.symvers` 或按源码调整。

生成格式（**第三列必须是 `vmlinux`**）：

```python
out.append(f"0x{crc:08x}\t{name}\tvmlinux\tEXPORT_SYMBOL{sec}")  # sec "" 或 "_gpl"
```

**坑**：第三列写成符号地址时，modpost 把它当模块名，`.modinfo` 会出现 `depends=0xffffff...` 一串地址。

---

## 3. 不同内核版本的构建环境与注意点

通用外部模块 flags（clang 系）：

```bash
export ARCH=arm64 SUBARCH=arm64 LLVM=1 LLVM_IAS=1
export CC=clang HOSTCC=clang
export CROSS_COMPILE=aarch64-linux-gnu-       # 或 NDK: aarch64-linux-android-
export CROSS_COMPILE_ARM32=arm-linux-gnueabi-
```

| 内核 | 推荐构建方式 | 说明 |
|---|---|---|
| 5.10 / 5.15 / 6.1 / 6.6 / 6.12 / 6.18 GKI | 直接用本仓库 GitHub Actions + DDK 镜像 | 已有矩阵 8 个 KMI；只要设备 KMI 匹配即可，不需要自建源码构建 |
| 5.4（非 GKI） | 方案 B/C；clang 用厂商 era 或 ZyC clang16 / NDK r29 | 检查 `copy_from_user_nofault`（可能没有 → 回退 `probe_user_read`/`probe_kernel_read`）；`__sys_setuid` 等还在；`set_fs` 还在；CFI 看配置 |
| 4.19 | 方案 A/B/C（已验证流程） | 见第 4 节 |
| 4.14 / 4.9 | 方案 B/C，风险更高 | 重点检查 syscall 符号名：老 arm64 内核可能是 `SyS_getpriority` / `sys_getpriority`，`routine_raw.c` 里 `SYS_PREFIX` 只区分 `<4.17` 用空前缀+`sys_*`，必要时在构建副本里改 `hooked_syscall_names`；`commit_creds` 调用点函数名可能不同，birth tag 会降级关闭但不影响 find_user hook；`CONFIG_THREAD_INFO_IN_TASK` 可能未开，tag 存储/继承行为需实测；`genl_family` 字段可能少，编译失败按目标头文件加版本宏 |
| 6.x 非 GKI/魔改 | 方案 B/C，用目标内核自己的 config + `modules_prepare` | 注意 `genl_family.resv_start_op`（已按 >=6.1 守卫）、kCFI/CFI（模块必须用目标配置编译并匹配 `struct module` 布局）、`set_fs` 已移除（代码只对 <5.8 使用）、`copy_from_user_nofault` 存在 |

构建前用目标内核 `include/linux/syscalls.h` / `arch/arm64/include/asm/syscall_wrapper.h` / `kernel/module.c` 确认符号名和 `check_version()` 行为；编译报错时优先加版本条件编译（只在临时构建副本里改，不动主仓库）。

---

## 4. 4.19（及老内核）关键兼容点

### 4.1 `copy_from_user_nofault`

Linux 4.19 通用源码没有该符号（只有 `probe_kernel_read` / `probe_user_read`）。主仓库已改为 kallsyms 动态解析；在构建副本里加回退：

```c
if (!fgp_copy_from_user_nofault_fn)
    fgp_copy_from_user_nofault_fn = (typeof(fgp_copy_from_user_nofault_fn))
        kallsyms_lookup_name("probe_user_read");
```

优先 `probe_user_read`：签名与 `const void __user *` 一致，对 CFI 友好；`probe_kernel_read` 签名是 `const void *`，CFI 下可能类型不匹配。5.4 若接口不同，按目标 `mm/maccess.c` 选择。

### 4.2 `CONFIG_MODVERSIONS` 与 `__versions`

4.19 `kernel/module.c` `check_version()` 行为：

- `__versions` 有同名条目但 CRC 不一致 → `bad_version` 加载失败；
- **没有同名条目 → `pr_warn_once("no symbol version for ...")` 后放行**；
- `__versions` 节不存在（`versindex == 0`）→ 走 `try_to_force_load()`，需 `CONFIG_MODULE_FORCE_LOAD=y`，成功也会 taint 内核。

所以方案 C 把 `__versions` 变成单项占位（64 字节 `{0, "__fgp_unused"}`）：只多一条一次性 dmesg 警告、不 taint。若知道目标 `module_layout` 的准确 CRC 可以只放这一条消除警告，但**绝不能放不确定的 CRC**。

替换方法：解析 ELF section header 找 `__versions`，文件尾追加 64 字节 entry（8 字节对齐），修改该 section 的 `sh_offset`/`sh_size`。其他内核版本先看其 `kernel/module.c` 的 `check_version()` 是否同样“缺条目只警告”。

### 4.3 Clang CFI（`CONFIG_CFI_CLANG=y`）

- 目标内核开 CFI 时 `struct module` 多 `cfi_check` 字段（`.gnu.linkonce.this_module` 0x380 → 0x3c0）；**模块编译配置必须同样启用 `CONFIG_CFI_CLANG`**。
- CFI 模块会生成 `.cfi_jt` 并引用导出的 `__cfi_slowpath`，需要页对齐宽松 `__cfi_check`：

```c
#ifdef CONFIG_CFI_CLANG
void __cfi_check(unsigned long long id, void *ptr, void *diag)
    __attribute__((aligned(PAGE_SIZE)));
void __cfi_check(unsigned long long id, void *ptr, void *diag)
{
}
#endif
```

- 红米 ruby 的 `legacy_4_19_config.h`（用 `KCFLAGS="-include ..."` 注入）：

```c
#undef CONFIG_ARM64_LSE_ATOMICS
#undef CONFIG_HAVE_SYSCALL_TRACEPOINTS
#undef CONFIG_SLUB
#define CONFIG_SLOB 1
#ifndef CONFIG_CFI_CLANG
#define CONFIG_CFI_CLANG 1
#endif
```

### 4.4 其他已验证点

- 4.19 的 `getpriority/setpriority/ioprio_*` 仍调用 `find_user()`；
- `__arm64_sys_*`、`__se_sys_*`、`__do_sys_*`、`__sys_setuid` 等符号存在（kprobe 回退 helper 名可直接用）；
- arm64 4.19 已 `select THREAD_INFO_IN_TASK`，`thread_info.flags` 高位 tag 可用（TIF 最高到 25）；
- `sprint_symbol` 是 `EXPORT_SYMBOL_GPL`。

### 4.5 零宽字符（zwc）守卫（v0.0.11+，v0.0.15 的 near-island 新机制）

源码 `kernel/zwc.c`（unity build 进 `main.c`），raw 挂钩 `link_path_walk`。**不需要额外的 Kconfig/编译开关**，构建方式与普通 ko 相同，但有以下兼容与校验点：

- **结构体布局**：偏移由 userspace 经 BTF（`/sys/kernel/btf/vmlinux`）下发。编译时 `FGP_ZWC_RANDSTRUCT` 按目标内核 `CONFIG_RANDSTRUCT` / `CONFIG_RANDSTRUCT_FULL` / `CONFIG_RANDSTRUCT_PERFORMANCE` / `CONFIG_GCC_PLUGIN_RANDSTRUCT*` 判定：
  - 为 0（4.19 / 5.4 及未开 randstruct 的 GKI）时，缺 BTF 也能用编译期天然布局（`nd_dentry=8`、`nd_flags=56`、`d_parent=24`、`nd_path=0`，4.19–6.18 的 `nameidata`/`dentry` 前缀一致），`openat2 LOOKUP_IN_ROOT` 与相对路径基路径检查都生效；
  - 为 1 时不猜偏移，必须由 userspace 下发 BTF 才标记布局就绪，否则只有绝对路径检查（`⚠️零宽`）。
  - **布局协议版本 2**：`struct fgp_layout` 尾部追加 `nameidata_path_off`（20 字节）；内核同时接受旧 userspace 的 16 字节 version 1（此时 `nd_path` 不可用，相对路径回退旧 dentry 快照）。新 userspace 先发 20 字节，被旧内核 `-EINVAL`/不支持拒绝时自动回退重发 16 字节。三个核心偏移相同时，同开机周期内 v1/v2 混配互发不会 `-EBUSY`：v1 到达保留已装 `nd_path`，v2 到达可升级已装的 v1。
  - **构建配置里的 randstruct 必须和真机一致**（方案 B/C 用的是目标源码/defconfig，通常自动一致；手工加兼容头时别误开/误关）。
- **raw 挂钩不再自补丁**（v0.0.15）：init 时把 `link_path_walk` 解析进 `fgp_zwc_link_path_walk_fn`，经 `__nocfi` 指针调用，解决模块与内核镜像距离超过 ±128MB 时原来递归自补丁失败的问题。`__nocfi` 在 `kernel.h` 已有 `#ifndef` 兜底，4.19/5.4 头文件没有也能编。
- **调用点扫描**：遍历 `fgp_zwc_callers`（`path_lookupat`、`path_parentat`、`path_openat`、`filename_lookup`、`filename_parentat`、`__filename_parentat`、`do_filp_open`、`do_tmpfile`、`do_o_path` 及各自 `.cold`）里目标为 `link_path_walk` 或 CFI jump table 入口的 BL/B。依赖 kallsyms 能看到这些符号（`CONFIG_KALLSYMS_ALL=y` 仍必须；static/LTO 符号由仓库自带 kallsyms walker 找）。老内核缺某个函数名返回 `-ENOENT` 会跳过；一个调用点都没有才退 kprobe。
- **near-island veneer（v0.0.15）**：调用点与模块处理器超出 arm64 BL/B ±128MB 时，在 `[_text,_end]` 之外 ±128MB 且位于 vmalloc 区的范围内用 `__vmalloc_node_range` 分配一页共享跳板（`LDR X16, #8; BR X16; <target>`），`set_memory_ro/x` 封页，全部调用点一次 `stop_machine` 原子发布，失败/卸载时恢复原指令。运行时通过 kallsyms 解析：
  `_text`、`_end`、`__vmalloc_node_range`（或 `__vmalloc_node_range_noprof`）、`set_memory_ro`、`set_memory_x`、`caches_clean_inval_pou`（老内核回退 `__flush_icache_range`）、`is_vmalloc_or_module_addr`、`aarch64_insn_patch_text_nosync`。
  - 任一符号缺失 → raw 提交失败 → 打印原因后自动退 kprobe（功能仍在，每次路径解析多一次 kprobe 开销）；
  - 检测到 `kasan_module_alloc` / `kasan_alloc_module_shadow`（开了 KASAN 的内核）直接禁用 island，退 kprobe；
  - 4.19 的 `__vmalloc_node_range` 就是 9 参（末尾 `const void *caller`），与 `fgp_vmalloc_range_fn` 一致；若某魔改内核原型不同，在构建副本里改该 typedef。
  - `VM_FLUSH_RESET_PERMS` 需要 ≥4.16，4.19 有；`asm/pgtable.h`、`linux/cpu.h` 4.19 也都有。
- **4.19 / 5.4 兼容**：`copy_from_kernel_nofault` 在 `<5.8` 由 `main.c` 的 `__weak` 回退（内部 `set_fs(KERNEL_DS)`）提供，**不用**像 `copy_from_user_nofault` 那样在构建副本打补丁；`take_dentry_name_snapshot` / `release_dentry_name_snapshot` 经 `kallsyms_lookup_name` 解析，缺失只禁用相对路径基路径检查（打 warning），不影响加载。`stop_machine`、`krealloc`、`cpu_online_mask` 4.19 均有。
- **相对路径基路径（阶段 2A）**：`nd->path` 偏移由布局 version 2 下发，内核经 `kallsyms_lookup_name("d_path")` 解析并在 `__nocfi` 包装下调用 `d_path()`（`GFP_ATOMIC` 临时缓冲，4096 字节，用完即释放），把绝对基准路径解析进组件栈后再解析相对路径，修复深目录（>128 组件）截断与挂载边界绕过；`LOOKUP_IN_ROOT` 下 `..` 弹出不得越过基路径。`d_path` 不可用或失败时回退旧 dentry 快照逻辑（fail-open）。
- **解析逻辑修复**（v0.0.13 `a293a45`）：遇到 `Android<零宽>/data/../..` 时先标记 blocked 再做 `..` 回溯，纯软件逻辑，无构建影响。
- **真机校验（dmesg）**：
  - `zwc: raw link_path_walk hook active (N site(s))` 或 `(N site(s), near-island veneer)` = raw 生效（`✅零宽`）；
  - `zwc: natural layout ready (randstruct disabled)` = 无 BTF 天然布局生效；
  - `zwc: layout ready (nd_dentry=.. nd_flags=.. d_parent=.. nd_path=..)` = userspace 下发了 BTF 偏移（旧 16 字节布局显示 `nd_path=n/a 0`）；
  - `zwc: kprobe fallback active (higher per-lookup cost)` = 退回 kprobe（`⚠️零宽`），看前一行 `zwc: raw patch failed: <err>` / `scanning ... failed` 定位原因；
  - `zwc: link_path_walk unresolved` = kallsyms 找不到符号，零宽不生效，但不影响 getpriority 隐藏部分加载。
  - 状态显示和 BTF 偏移下发都在 userspace（`bin/fgp-sync`）：安装包必须带同版本（v0.0.13+）bin，旧 bin 配新 ko 不会下发布局。

---

## 5. 临时构建辅助文件

下面这些文件只放在仓库外的临时工作目录里，**不要提交到主仓库**；所有版本补丁都在 CI 工作副本里做：

- `patch_ruby_module.py`：给 fgp 工作副本打 `__cfi_check` / `probe_user_read` 回退，并替换 `__versions`
- `ruby_legacy_config.h`：4.19 CFI/SLOB 配置覆盖
- `ruby_symvers_stub.txt`：全部导出符号名、CRC=0 的 stub（仅让 modpost 不报错）
- `.github/workflows/build-lite.yml`：K40 精简构建（方案 B）
- `.github/workflows/build-ruby.yml`：ruby 代理 ABI 构建（方案 C）
- `.github/workflows/build.yml`：K40 完整内核构建（方案 A，很慢）

临时仓库流程（可在仓库外新建一个私有仓库来跑自定义 workflow，不改主仓库）：

```bash
mkdir -p <workdir>/fgp-build/.github/workflows
# 写 workflow
cd <workdir>/fgp-build
git init -b main && git add . && git commit -m ...
gh repo create <your-account>/fgp-build --private
git push https://github.com/<your-account>/fgp-build.git HEAD:main   # 需要代理时加 -c http.proxy=...
gh workflow run build-lite.yml --repo <your-account>/fgp-build --ref main
```

踩坑：

- `actions/checkout` 的 `ref` 不支持短 SHA（当分支 fetch 失败），用分支名或完整 SHA；
- 私有仓库删除需要 `delete_repo` scope：`gh auth refresh -h github.com -s delete_repo`；
- 编译环境冷启动时，方案 A 的完整内核构建会很慢；能拿 Image 就优先方案 B。

---

## 6. 校验产物

### 6.1 静态检查

```bash
llvm-readelf -p .modinfo fgetpriority.ko        # vermagic = 目标 uname -r + 正确 flags
llvm-readelf -S fgetpriority.ko | grep -E "versions|this_module"
llvm-readelf -x __versions fgetpriority.ko      # CRC 是否与 symvers 一致 / 或占位项
llvm-nm -u fgetpriority.ko                      # 未定义符号是否都导出
```

- K40：40 条 `__versions` CRC 与 Image 提取结果逐项一致（`module_layout=0x23b64281`）；
- ruby：`.gnu.linkonce.this_module` 0x3c0 与社区 ruby 4.19 参考模块一致。

### 6.2 结构体偏移对照（方案 C 必做）

```bash
llvm-dwarfdump -c --name=task_struct ref.ko | grep -A2 ...
# 参考 ruby 4.19：thread_info 0x0, mm 0x500, real_parent 0x5c0, real_cred 0x758, cred 0x760
llvm-objdump -d fgetpriority.ko | grep -E "#0x(760|5c0|500)\b"
```

### 6.3 真机

在 root shell 中执行：

```bash
uname -r
lsmod | grep fgetpriority
dmesg | grep -i fgetpriority
/data/adb/modules/fgetpriority-next/bin/fgp-sync --status
```

加载后 `/proc/modules`、`/sys/module`、`/proc/kallsyms` 应无 fgetpriority；用 `uidbench`（caller 取 HMA 配置中 caller uid，hidden 取规则 target uid，absent 取不存在 uid）验证隐藏和时序。若设备加载失败，让用户提供 `uname -r`、`dmesg`、insmod/ksud 报错。

---

## 7. 打安装包

1. 取与目标 ko 同一 commit/Release 的 `fgetpriority_vX.Y.Z.zip` 解压作模板，用其中的 `bin/` 与模块脚本（`bin/fgp-sync` 必须与 ko 配套，不要混用不同版本）。
2. 删除 `ko/` 下其他 KMI 的 ko，放入编译好的 ko，命名匹配 `customize.sh` 的 KMI 识别（v0.0.15 `62be463` 起）：
   - `uname -r` 含 `android` 分支名：直接用 `androidXX-<ver>_arm64_fgetpriority.ko`；
   - `uname -r` 不含 `android`（vendor 内核，如 `4.19.325-...`、`5.10.233-gki-...`）：先查 `ksud boot-info current-kmi`（去掉 `-kg*` 后缀，形如 `android12-5.10` / `android13-5.15` 才采纳），再退回按 `uname -r` 主版本.次版本匹配；
   - 所以 4.19 仍用 `4.19_arm64_fgetpriority.ko`；vendor 5.10/5.15 如果是 GKI，直接用 `android12-5.10_arm64_fgetpriority.ko`（或 `android13-5.10` / 对应分支）命名，安装时由 ksud 命中正确分支，避免按版本乱选第一个。
3. `llvm-strip -d ko/4.19_arm64_fgetpriority.ko` 去 debug 节。
4. `module.prop` 标区分版本（如 `v0.0.16-k40-4.19` / `v0.0.16-ruby-4.19.191`），id 保持 `fgetpriority-next`，`versionCode` 保持与模板一致；可以直接覆盖同 id 模块，重启生效。
5. 重新 zip：根目录直接是 `module.prop`、`customize.sh`、`service.sh`、`uninstall.sh`、`bin/`、`ko/`；所有 `.sh` **必须是 LF 行尾**；脚本/bin 0755。
6. 计算 `sha256sum` 发给对方。

---

## 8. 常见报错速查

| 现象 | 原因 / 处理 |
|---|---|
| `version magic '...' should be '...'` | flags 不一致，或有/无 `__versions` 导致的比较方式不同；检查 `CONFIG_PREEMPT/SMP/MODULE_UNLOAD/MODVERSIONS` 和完整版本串。 |
| `Unknown symbol xxx` | 符号未导出/不存在；4.19 常见 `copy_from_user_nofault`，走 kallsyms 动态解析或回退。 |
| `disagrees about version of symbol module_layout` | `__versions` 中 `module_layout` CRC 不对；放准确 CRC 或按 4.2 用占位项去掉该条目。 |
| dmesg `no symbol version for ...` | 占位 `__versions` 导致，一次警告不阻止加载。 |
| `Text file busy` | 覆盖运行中的二进制前先停 daemon/进程。 |
| `modinfo` 中 `depends=0xffffff...` | `Module.symvers` 第三列写成地址，应为 `vmlinux`。 |
| `__cfi_slowpath` / 模块 init 失败 | 目标内核有 CFI：编译配置开 `CONFIG_CFI_CLANG`、提供页对齐宽松 `__cfi_check`，且结构体布局匹配。 |
| 同一次开机重复跑 `service.sh` | 新脚本用 `.loaded_boot` boot_id 标记防重复；更新 ko 必须重启。 |
| dmesg `zwc: ... trying kprobe fallback` | 零宽 raw 补丁失败自动退 kprobe：看 `failed: <err>`。`-EOPNOTSUPP` 多为缺 island 所需符号（见 4.5）；`-ENOMEM`/`-ERANGE` 为跳板分配失败/调用点跨度冲突；`-ENOENT` 为没扫到调用点。可用 `cat /proc/kallsyms | grep -E " aarch64_insn_patch_text_nosync| __vmalloc_node_range| set_memory_ro"` 核对。 |
| `zwc: link_path_walk unresolved` / `✅零宽` 不出现 | kallsyms 找不到 `link_path_walk`（`CONFIG_KALLSYMS` 被裁剪或函数被内联/改名）；零宽失效但模块其余功能照常加载，按目标 `fs/namei.c` 核对符号名与调用者列表。 |
| 卡片 `⚠️零宽 热补丁模式（布局未就绪）` | 内核开了 RANDSTRUCT 且无 `/sys/kernel/btf/vmlinux`；需保证 `bin/fgp-sync` 为同版本并已执行 BTF 布局下发，或换未开 randstruct 的内核。 |

---

## 9. 已验证实例

| 设备 | uname -r | 方案 | 产物 |
|---|---|---|---|
| 红米 K40 | `4.19.325-Ikun-KirinNova` | B（Image CRC + KirinNova 源码配置流程） | `fgetpriority_v0.0.10_k40_4.19.325.zip` |
| 红米 Note 12 Pro+ | `4.19.191-g24709ea0ff4a` | C（ruby-s-oss 代理 ABI + 占位版本 + CFI 兼容） | `fgetpriority_v0.0.10_note12proplus_4.19.191.zip` |

两者均未在对应真机验证（构建/静态校验通过）。当时基于 v0.0.10 打包；新构建请改用最新 Release 的 `bin/` 与脚本模板。
