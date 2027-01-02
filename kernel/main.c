// SPDX-License-Identifier: GPL-2.0-only
/* Modified by chenen-droid, 2026 (fgetpriority-next fork). */
/*
 * Copyright (C) 2026 \xx
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 *
 */
#include "kernel.h"

#if !defined(__aarch64__)
static_assert(1 == 0, "ARM64 only!");
#endif

#ifdef pr_fmt
#undef pr_fmt
#define pr_fmt(fmt) "fgetpriority: " fmt
#endif

#ifdef MODULE /* overrides for LKM */

static uintptr_t aarch64_insn_patch_text_fn = 0x0;
static __nocfi int __aarch64_insn_patch_text(void *addrs[], u32 insns[], int cnt)
{
	assume(!!aarch64_insn_patch_text_fn);
	return ((typeof(__aarch64_insn_patch_text) *)aarch64_insn_patch_text_fn)(addrs, insns, cnt);
}
#define aarch64_insn_patch_text __aarch64_insn_patch_text

static uintptr_t aarch64_insn_gen_branch_imm_fn = 0x0;
static __nocfi u32 __aarch64_insn_gen_branch_imm(unsigned long pc, unsigned long addr, enum aarch64_insn_branch_type type)
{
	assume(!!aarch64_insn_gen_branch_imm_fn);
	return ((typeof(__aarch64_insn_gen_branch_imm) *)aarch64_insn_gen_branch_imm_fn)(pc, addr, type);
}
#define aarch64_insn_gen_branch_imm __aarch64_insn_gen_branch_imm

static uintptr_t kallsyms_lookup_name_fn = 0x0;
static __nocfi unsigned long __kallsyms_lookup_name(const char *name)
{
	assume(!!kallsyms_lookup_name_fn);
	return ((typeof (__kallsyms_lookup_name) *)kallsyms_lookup_name_fn)(name);
}
#define kallsyms_lookup_name __kallsyms_lookup_name

/*
 * Resolved via kallsyms at init so the module does not depend on an exported
 * copy_from_user_nofault symbol (several GKI/vendor kernels do not export it).
 */
static long (*fgp_copy_from_user_nofault_fn)(void *dst,
					     const void __user *src,
					     size_t size);

/* Optional native helpers; absent on some trimmed GKI/vendor builds. */
static uintptr_t fgp_kallsyms_lookup_size_offset_fn;
static uintptr_t fgp_kallsyms_walk_fn;

/**
 * user suppliable kallsyms_lookup_name address
 *
 * kind of needed on KP users. kernel addresses are shifted hugely.
 * I'm not scanning shit that huge.
 */
module_param(kallsyms_lookup_name_fn, ulong, 0000);
MODULE_PARM_DESC(kallsyms_lookup_name_fn, "kallsyms_lookup_name symaddr");

/**
 *  kallsyms_lookup_size_offset from sprint_symbol actually
 */
static int compat_kallsyms_lookup_size_offset(unsigned long addr, unsigned long *symbolsize, unsigned long *offset)
{
	char buf[KSYM_SYMBOL_LEN];
	unsigned long u_sz;
	unsigned long u_off;

	if (!addr || !symbolsize || !offset)
		return 0;

	if (!(sprint_symbol(buf, addr) > 0))
		return 0;		
	
//	pr_info("symbol is: %s \n", buf);

	char *c_sz = strchr(buf, '/');
	if (!c_sz)
		return 0;

	// symbol may be followed by " [module]" in sprint_symbol output
	char *sz_str = c_sz + 1;
	char *sz_end = sz_str;
	while (*sz_end && *sz_end > ' ' && *sz_end != '[')
		sz_end++;
	*sz_end = '\0';

	if (kstrtoul(sz_str, 0, &u_sz))
		return 0;

	// null '/', strtok called back.
	c_sz[0] = 0;

	char *c_off = strchr(buf, '+');
	if (!c_off)
		return 0;

	char *off_str = c_off + 1;
	char *off_end = off_str;
	while (*off_end && *off_end > ' ')
		off_end++;
	*off_end = '\0';

	if (kstrtoul(off_str, 0, &u_off))
		return 0;

//	pr_info("symbol_size: %zu \n", u_sz);
//	pr_info("symbol_offset: %zu \n", u_off);

	*symbolsize = u_sz;
	*offset = u_off;

	return 1;
}
#define kallsyms_lookup_size_offset compat_kallsyms_lookup_size_offset

#ifdef MODULE
static noinline __nocfi int fgp_native_lookup_size_offset(unsigned long addr,
						      unsigned long *symbolsize,
						      unsigned long *offset)
{
	int (*fn)(unsigned long, unsigned long *, unsigned long *) =
		(void *)READ_ONCE(fgp_kallsyms_lookup_size_offset_fn);

	if (!fn)
		return 0;
	return fn(addr, symbolsize, offset);
}
#else
static int fgp_native_lookup_size_offset(unsigned long addr,
					 unsigned long *symbolsize,
					 unsigned long *offset)
{
	(void)addr;
	(void)symbolsize;
	(void)offset;
	return 0;
}
#endif

static int bootstrap_kallsyms_lookup_name(uintptr_t ptr)
{
	extern long copy_from_kernel_nofault(void *dst, const void *src, size_t size);

	constexpr int max_iter = 400000;
	constexpr char sym[] = "kallsyms_lookup_name+";
	uintptr_t anchor = ptr;

	char buf[KSYM_SYMBOL_LEN];
	uint32_t ibuf;
	int iter = 0;

	uintptr_t curr = ptr;
	bool up = true;

	// record
	uintptr_t r_high = 0x0;
	uintptr_t r_low = 0x0;

	/**
	 * radiating scan, expect some cache trashing.
	 * however for this one it is worth it.
	 */
start_r:
	if (iter >= max_iter) {
		pr_err("%s: bootsrap fail! iter: %d range: 0x%lx ~ 0x%lx\n", __func__, iter, r_high, r_low);
		return -ERANGE;
	}

	if (!!copy_from_kernel_nofault(&ibuf, (void *)curr, sizeof(uint32_t)))
		goto inc;

	if (sprint_symbol(buf, curr) < sizeof(sym))
		goto inc;

	if (strstarts(buf, sym))
		goto found_candidate;

inc: // assumes that kallsyms_lookup_name is atleast 32 insns
	if (up) {
		iter++;
		r_high = curr;
		curr = anchor + sizeof(uint32_t) * 16 * iter;
		up = false;
	} else {
		r_low = curr;
		curr = anchor - sizeof(uint32_t) * 16 * iter;
		up = true;
	}

	goto start_r;

found_candidate:;
	char *sl = strchr(buf, '/');
	if (!sl)
		goto inc;
	
	sl[0] = 0;

	char *pl = strchr(buf, '+');
	if (!pl)
		goto inc;

	pr_debug("candidate found: %s @ 0x%lx\n", buf, curr);

	unsigned long offset;
	if (kstrtoul(pl + 1, 0, &offset))
		goto inc;

	uintptr_t test_p = curr - offset;
	if (!(sprint_symbol(buf, test_p) > 0))
		goto inc;

	if (!strstr(buf, "+0x0"))
		goto inc;

	curr = curr - offset;
	pr_debug("%s: %s found at 0x%lx iter: %d range: 0x%lx ~ 0x%lx\n", __func__, buf, curr, iter, r_high, r_low);
	*(volatile uintptr_t *)&kallsyms_lookup_name_fn = curr;
	smp_mb();
	return 0;
}

static int bootstrap_module(void)
{
	/**
	 * holy fucking shit. KP shifts the kernel so much that
	 * it is unplausible to scan at this point. reee
	 *
	 * this serves as a fallback for now.
	 * will out figure shit later. (261105)
	 */
	if (!kallsyms_lookup_name_fn)
		goto bootstrap;
		
	constexpr char ksym[] = "kallsyms_lookup_name";
	char buf[KSYM_SYMBOL_LEN];

	if (sprint_symbol(buf, kallsyms_lookup_name_fn) < sizeof(ksym))
		goto bootstrap;

	if (!strstarts(buf, ksym))
		goto bootstrap;

	pr_debug("kallsyms_lookup_name: 0x%lx (via module_param)\n", kallsyms_lookup_name_fn);
	goto resolve;

bootstrap:;
	constexpr char sym[] = "sprint_symbol";
	uintptr_t addr = (uintptr_t)&sprint_symbol;
	pr_debug("%s: %s @ 0x%lx\n", __func__, sym, addr);
	int err = bootstrap_kallsyms_lookup_name(addr);
	if (err)
		return err;
resolve:
	aarch64_insn_gen_branch_imm_fn = (uintptr_t)kallsyms_lookup_name("aarch64_insn_gen_branch_imm");
	if (!aarch64_insn_gen_branch_imm_fn)
		return -ENOENT;

	aarch64_insn_patch_text_fn = (uintptr_t)kallsyms_lookup_name("aarch64_insn_patch_text");
	if (!aarch64_insn_patch_text_fn)
		return -ENOENT;

	fgp_copy_from_user_nofault_fn = (typeof(fgp_copy_from_user_nofault_fn))
		kallsyms_lookup_name("copy_from_user_nofault");
	if (!fgp_copy_from_user_nofault_fn)
		pr_warn("copy_from_user_nofault unavailable; cmdline fallback disabled\n");

	fgp_kallsyms_lookup_size_offset_fn =
		kallsyms_lookup_name("kallsyms_lookup_size_offset");
	fgp_kallsyms_walk_fn = kallsyms_lookup_name("kallsyms_on_each_symbol");

	smp_mb();

	return 0;
}

static struct kobject *mod_kobj_parent_backup = nullptr;

#endif // MODULE

// override kprobe reg and unreg
static __nocfi int __register_kprobe(struct kprobe *p)
{
	typeof(__register_kprobe) *fn = kallsyms_lookup_name("register_kprobe");
	if (!fn)
		return -ENOENT;
	return fn(p);
}
#define register_kprobe __register_kprobe

static __nocfi void __unregister_kprobe(struct kprobe *p)
{
	typeof(__unregister_kprobe) *fn = kallsyms_lookup_name("unregister_kprobe");
	if (!fn)
		return;
	fn(p);
}
#define unregister_kprobe __unregister_kprobe

static size_t get_ksym_size(uintptr_t symbol_addr)
{
	unsigned long offset = 0;
	unsigned long symbolsize = 0;

	/* Prefer the native lookup; some kernels trim it, keep the parser fallback. */
	if (!fgp_native_lookup_size_offset(symbol_addr, &symbolsize, &offset) ||
	    !symbolsize) {
		offset = 0;
		symbolsize = 0;
		if (!kallsyms_lookup_size_offset(symbol_addr, &symbolsize, &offset))
			symbolsize = 0;
	}
	if (!symbolsize) {
		pr_warn("%s: failed to resolve symbol size for 0x%lx\n",
			__func__, symbol_addr);
		return 0;
	}
	if (offset)
		pr_debug("%s: symbol 0x%lx has offset 0x%lx\n", __func__,
			 symbol_addr, offset);

	return symbolsize;
}

/*
 * The module hides itself from the module list during init, so kallsyms can
 * no longer resolve or size module-local symbols when hooks are armed later
 * from FGP_CMD_SET_ABI.  Use direct symbol addresses and cache their sizes
 * while the module is still visible (or so early that the resolver works).
 */
struct fgp_self_sym {
	uintptr_t addr;
	size_t size;
};

#define FGP_SELF_SYM_COUNT 2u
static struct fgp_self_sym fgp_self_syms[FGP_SELF_SYM_COUNT];

static size_t fgp_self_sym_size(uintptr_t addr)
{
	unsigned int i;

	for (i = 0; i < FGP_SELF_SYM_COUNT; i++) {
		if (fgp_self_syms[i].addr == addr && fgp_self_syms[i].size)
			return fgp_self_syms[i].size;
	}
	return get_ksym_size(addr);
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0) // probe_kernel_read
__weak long copy_from_kernel_nofault(void *dst, const void *src, size_t size)
{
	// https://elixir.bootlin.com/linux/v5.2.21/source/mm/maccess.c#L27
	long ret;
	mm_segment_t old_fs = get_fs();

	set_fs(KERNEL_DS);
	pagefault_disable();
	ret = __copy_from_user_inatomic(dst, (__force const void __user *)src, size);
	pagefault_enable();
	set_fs(old_fs);

	return ret ? -EFAULT : 0;
}
#endif

#include "arch.h"
#include "arm64_branch_patch.h"
#include "abi.c"
#include "conflict.c"
#include "policy.c"
#include "tag.c"
#include "routine.h"
#include "routine_raw.c"
#include "routine_kp.c"
#include "zwc.c"
#include "stat_guard.c"

/* Cache module-local symbol addresses/sizes while kallsyms can still see us. */
static void fgp_cache_self_syms(void)
{
	uintptr_t addrs[FGP_SELF_SYM_COUNT];
	unsigned int i;

	addrs[0] = (uintptr_t)&gphook_find_user;
	addrs[1] = (uintptr_t)&gphook_commit_creds;
	for (i = 0; i < FGP_SELF_SYM_COUNT; i++) {
		if (!fgp_self_syms[i].addr) {
			fgp_self_syms[i].addr = addrs[i];
			fgp_self_syms[i].size = get_ksym_size(addrs[i]);
		}
	}
}

/*
 * Arm every hook after the runtime task layout/current ABI has been
 * validated.  Hooks installed here check fgp_hooks_armed and forward to the
 * native function until the final store below, so a partially installed or
 * concurrently entered hook can never use unvalidated offsets.
 */
static int fgp_arm_hooks(void)
{
	int hook_ret;
	int zwc_ret;

	if (READ_ONCE(fgp_hooks_armed))
		return 0;
	if (!fgp_abi_ready_now())
		return -EINVAL;

	/* No hook may act on tag state until the final armed store below. */
	fgp_tag_enable(false);

	hook_ret = getpriority_hook_init();
	pr_debug("init: ret: %d\n", hook_ret);
	if (!hook_ret) {
		fgp_tag_prime();
	} else {
#ifdef MODULE
		if (raw_hooks_residual()) {
			int exit_ret = getpriority_hook_exit();

			fgp_tag_enable(false);
			if (raw_hooks_residual()) {
				pr_err("init: raw hook rollback incomplete (%d/%d); staying unarmed\n",
				       hook_ret, exit_ret);
				return hook_ret;
			}
			/* Rollback succeeded on retry; continue with kprobe fallback. */
		}
#endif
		pr_warn("init: raw branch patching fail! falling back to kprobes!\n");
		hook_ret = getpriority_kp_init();
		if (hook_ret) {
			pr_err("init: kp fallback failed! ret: %d\n",
			       hook_ret);
			fgp_tag_enable(false);
			getpriority_hook_exit();
			getpriority_kp_exit();
			return hook_ret;
		}
	}

	zwc_ret = fgp_zwc_init();
	if (zwc_ret)
		pr_warn("init: zero-width path guard unavailable: %d\n",
			zwc_ret);

#ifdef MODULE
	if (!READ_ONCE(fgp_skip_stat))
		fgp_stat_init();
#else
	fgp_stat_init();
#endif

	smp_wmb();
	WRITE_ONCE(fgp_hooks_armed, true);
	pr_info("init: hooks armed (current=%s)\n",
		fgp_abi_current_name(READ_ONCE(fgp_current_abi)));
	return 0;
}

static int fgp_apply_user_abi(const struct fgp_abi *wire)
{
	int ret;

	/* Module init still owns the ABI state; tell userspace to retry. */
	if (!READ_ONCE(fgp_init_complete))
		return -EAGAIN;
	mutex_lock(&fgp_arm_lock);
	if (READ_ONCE(fgp_hooks_armed)) {
		mutex_unlock(&fgp_arm_lock);
		return 0;
	}
	ret = fgp_abi_accept_user(wire);
	if (ret) {
		mutex_unlock(&fgp_arm_lock);
		return ret;
	}
	if (!fgp_abi_ready_now()) {
		mutex_unlock(&fgp_arm_lock);
		return -EINVAL;
	}
	ret = fgp_arm_hooks();
	mutex_unlock(&fgp_arm_lock);
	return ret;
}

static int __init fgetpriority_init(void)
{
	pr_debug("init: Hello World!\n");

#ifdef MODULE
	int err = bootstrap_module();
	if (err)
		return err;
#endif
	int ret = fgp_conflict_init();
	if (ret) {
		pr_err("init: conflict guard failed: %d\n", ret);
		return ret;
	}
	ret = fgp_policy_init();
	if (ret) {
		fgp_conflict_exit();
		return ret;
	}

	fgp_cache_self_syms();

	/*
	 * Serialize the initial ABI self-test and arming against a concurrent
	 * FGP_CMD_SET_ABI: fgp_apply_user_abi() rejects calls with -EAGAIN until
	 * fgp_init_complete is published below.
	 */
	mutex_lock(&fgp_arm_lock);
	if (fgp_abi_init_selftest()) {
		ret = fgp_arm_hooks();
		if (ret) {
			pr_err("init: hook arming failed: %d\n", ret);
#ifdef MODULE
			if (raw_hooks_residual()) {
				pr_err("init: raw hooks still active (unarmed, forwarding); keeping module loaded\n");
				goto keep_loaded;
			}
#endif
			mutex_unlock(&fgp_arm_lock);
			fgp_policy_exit();
			fgp_conflict_exit();
			return ret;
		}
	} else {
		pr_info("init: waiting for userspace ABI layout before arming hooks\n");
	}

#ifdef MODULE
keep_loaded:;
	/*
	 * A new ko may stay unarmed until userspace validates the runtime ABI;
	 * keep it loaded and pinned like an armed module so userspace can arm
	 * it later and residual raw hooks can never point at freed code.
	 */
	mod_kobj_parent_backup = THIS_MODULE->mkobj.kobj.parent;
	kobject_del(&THIS_MODULE->mkobj.kobj);
	/*
	 * Hooks in this module are reached through patched syscall branches that
	 * hold no module reference. Pin the module so rmmod cannot free code an
	 * in-flight syscall may still execute; updates/removal take effect after
	 * a reboot.
	 */
	try_module_get(THIS_MODULE);
	fgp_conflict_hide_self();
#endif
	WRITE_ONCE(fgp_init_complete, true);
	mutex_unlock(&fgp_arm_lock);
	pr_debug("init: ok!\n");
	return 0;
}

static void __exit fgetpriority_exit(void)
{
#ifdef MODULE
	WRITE_ONCE(fgp_hooks_armed, false);
	smp_mb();
	fgp_stat_exit();
	int r = getpriority_hook_exit();
	if (r)
		pr_err("%s: hook cleanup incomplete: %d\n", __func__, r);

	getpriority_kp_exit();
	fgp_zwc_exit();
	fgp_tag_enable(false);
	fgp_policy_exit();
	fgp_conflict_exit();

	int ret = kobject_add(&THIS_MODULE->mkobj.kobj, mod_kobj_parent_backup, "%s", THIS_MODULE->name);
	if (ret)
		pr_err("%s: kobject_add failed: %d\n", __func__, ret);

	pr_debug("exit: Goodbye!\n");
	return;

#else /* ! MODULE */
	__builtin_trap();
	__builtin_unreachable();
#endif /* ! MODULE */
}

module_init(fgetpriority_init);
module_exit(fgetpriority_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("xx");
MODULE_DESCRIPTION("fgetpriority");

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
MODULE_IMPORT_NS("VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
#endif
