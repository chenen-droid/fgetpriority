// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 \xx
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 *
 */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wpragmas"
#pragma GCC diagnostic ignored "-Winfinite-recursion"

#if defined(__GNUC__) && !defined(__clang__)
#define KEEP_SYMBOL_NO_TAIL __attribute__((used)) noinline __attribute__((optimize("no-optimize-sibling-calls")))
#else
#define KEEP_SYMBOL_NO_TAIL __attribute__((used)) noinline __attribute__((disable_tail_calls))
#endif

#ifdef MODULE /* stub for free_uid() */
__asm__ (
	"\n .text			"
	"\n .p2align 2			"
	"\n .global gp_free_uid		"
	"\n gp_free_uid:		"
	"\n brk #1			"
);
KEEP_SYMBOL_NO_TAIL void gp_free_uid(struct user_struct *up);

#else /* ! MODULE */
extern void free_uid(struct user_struct *);
#define gp_free_uid free_uid
#endif /* ! MODULE */

KEEP_SYMBOL_NO_TAIL struct user_struct *gphook_find_user(kuid_t uid)
{
	// we can actually return early if we want to
	// but, this makes sure everything does the same work.
	struct user_struct *ret = gphook_find_user(uid);
	/*
	 * Clang folds the recursive return value to NULL under -O1+ since
	 * this function only returns either the recursive result or NULL.
	 * Keep the loaded result opaque so the non-filtered path returns it.
	 */
	asm volatile("" : "+r"(ret));
	if (getpriority_should_swap(*(int *)&uid)) {
		gp_free_uid(ret);
		return nullptr;
	}

	return ret;
}

#pragma GCC diagnostic pop
#undef KEEP_SYMBOL_NO_TAIL

#ifdef CONFIG_MODULES
#define kernel_function_lookup(name) kallsyms_lookup_name(#name)
#else
#define kernel_function_lookup(name) ({ 						\
	pr_info("kernel_function_lookup: %s addr: 0x%lx\n", #name, (uintptr_t)&name);	\
	(uintptr_t)&name; 								\
})
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 17, 0)
#define SYS_PREFIX "__arm64_"
#else
#define SYS_PREFIX ""
#endif

static const char *const hooked_syscall_names[] = {
	SYS_PREFIX "sys_getpriority",
	SYS_PREFIX "sys_setpriority",
	SYS_PREFIX "sys_ioprio_set",
	SYS_PREFIX "sys_ioprio_get",
};
#define HOOKED_SYSCALL_COUNT countof(hooked_syscall_names)

static uintptr_t raw_find_user_addr;
static uintptr_t raw_callsites[HOOKED_SYSCALL_COUNT];
static size_t raw_callsite_widths[HOOKED_SYSCALL_COUNT];
static unsigned int raw_hook_mask;

#ifdef MODULE
static bool raw_hooks_residual(void)
{
	return raw_hook_mask != 0;
}
#endif

static int raw_restore_external_callsites(void)
{
	int first_err = 0;
	uintptr_t hook_addr = (uintptr_t)&gphook_find_user;

	for (unsigned int i = 0; i < HOOKED_SYSCALL_COUNT; i++) {
		if (!(raw_hook_mask & (1U << i)))
			continue;

		int ret = arm64_b_or_bl_patch(raw_callsites[i],
					      raw_callsite_widths[i],
					      hook_addr, raw_find_user_addr);
		pr_info("%s: restore %s ret: %d\n", __func__,
			hooked_syscall_names[i], ret);
		if (ret && ret != -ENOENT) {
			pr_err("%s: restore %s failed: %d\n", __func__,
			       hooked_syscall_names[i], ret);
			if (!first_err)
				first_err = ret;
			continue;
		}
		raw_hook_mask &= ~(1U << i);
	}

	return first_err;
}

static __init int raw_patch_external_callsites(void)
{
	uintptr_t hook_addr = (uintptr_t)&gphook_find_user;

	for (unsigned int i = 0; i < HOOKED_SYSCALL_COUNT; i++) {
		uintptr_t callsite = kallsyms_lookup_name(hooked_syscall_names[i]);
		if (!callsite) {
			pr_err("%s: symbol %s not found\n", __func__,
			       hooked_syscall_names[i]);
			return -ENOENT;
		}

		size_t width = get_ksym_size(callsite);
		if (!width) {
			pr_err("%s: cannot resolve size of %s\n", __func__,
			       hooked_syscall_names[i]);
			return -ENOENT;
		}

		raw_callsites[i] = callsite;
		raw_callsite_widths[i] = width;
	}

	for (unsigned int i = 0; i < HOOKED_SYSCALL_COUNT; i++) {
		int ret;

		raw_hook_mask |= 1U << i;
		ret = arm64_b_or_bl_patch(raw_callsites[i],
					  raw_callsite_widths[i],
					  raw_find_user_addr, hook_addr);
		pr_info("%s: patch %s ret: %d\n", __func__,
			hooked_syscall_names[i], ret);
		if (ret) {
			pr_err("%s: patch %s failed: %d, rolling back\n",
			       __func__, hooked_syscall_names[i], ret);
			if (raw_restore_external_callsites())
				pr_err("%s: rollback incomplete, residual mask 0x%x\n",
				       __func__, raw_hook_mask);
			return ret;
		}
	}

	return 0;
}

static __init int getpriority_hook_init(void)
{
	uintptr_t symbol_addr = kallsyms_lookup_name("find_user");
	if (!symbol_addr)
		return -ENOENT;
	raw_find_user_addr = symbol_addr;

	uintptr_t hook_p = kernel_function_lookup(gphook_find_user);
	if (!hook_p)
		return -ENOENT;

	size_t hook_sz = get_ksym_size(hook_p);
	if (!hook_sz)
		return -ENOENT;

	int ret = arm64_b_or_bl_patch(hook_p, hook_sz, hook_p, symbol_addr);
	pr_info("patch_hook: gphook_find_user ret: %d \n", ret);
	if (ret)
		return ret;

#ifdef MODULE
	uintptr_t symbol_addr2 = kallsyms_lookup_name("free_uid");
	if (!symbol_addr2)
		return -ENOENT;

	uintptr_t gp_free_stub_p = kernel_function_lookup(gp_free_uid);
	if (!gp_free_stub_p)
		return -ENOENT;

	ret = arm64_b_or_bl_patch(hook_p, hook_sz, gp_free_stub_p, symbol_addr2);
	pr_info("patch_hook: gp_free_uid ret: %d \n", ret);
	if (ret)
		return ret;
#endif

	ret = raw_patch_external_callsites();
	if (ret)
		return ret;

	pr_info("%s: ok! \n", __func__);
	return ret;
}

static int getpriority_hook_exit(void)
{
	if (!raw_hook_mask)
		return 0;

	if (!raw_find_user_addr)
		return -ENOENT;

	int ret = raw_restore_external_callsites();
	if (ret)
		pr_err("%s: cleanup incomplete, residual mask 0x%x\n",
		       __func__, raw_hook_mask);
	return ret;
}
