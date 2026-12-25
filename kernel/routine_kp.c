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

// heapified kprobe registration, original from https://github.com/tiann/KernelSU/commit/4593ae81c
static struct kprobe *init_kprobe(const char *name, kprobe_pre_handler_t handler)
{
	struct kprobe *kp = kzalloc(sizeof(struct kprobe), GFP_KERNEL | __GFP_NOFAIL);
	kp->symbol_name = name;
	kp->pre_handler = handler;

	int ret = register_kprobe(kp);
	pr_debug("%s: register %s kprobe: %d\n", __func__, name, ret);
	if (ret) {
		kfree(kp);
		return nullptr;
	}

	return kp;
}

static void destroy_kprobe(struct kprobe **kp_ptr)
{
	struct kprobe *kp = *kp_ptr;
	if (!kp)
		return;

	unregister_kprobe(kp);
	synchronize_rcu();
	kfree(kp);
	*kp_ptr = nullptr;
}

static struct kprobe *kp_find_user = nullptr;

static const char *const kp_helper_names[] = {
	"__se_sys_getpriority",
	"__do_sys_getpriority",
	"__se_sys_setpriority",
	"__do_sys_setpriority",
	"__se_sys_ioprio_set",
	"__do_sys_ioprio_set",
	"__se_sys_ioprio_get",
	"__do_sys_ioprio_get",
};
static uintptr_t kp_helper_addrs[countof(kp_helper_names)];
static size_t kp_helper_widths[countof(kp_helper_names)];

static void kp_resolve_helper_ranges(void)
{
	unsigned int i;

	for (i = 0; i < countof(kp_helper_names); i++) {
		uintptr_t addr = kallsyms_lookup_name(kp_helper_names[i]);
		size_t width;

		if (!addr)
			continue;
		width = get_ksym_size(addr);
		if (!width)
			continue;
		kp_helper_addrs[i] = addr;
		kp_helper_widths[i] = width;
	}
}

/*
 * Return true when the find_user() caller is one of the hooked syscalls.
 * On arm64 the syscall entry wrapper may inline the syscall body, or the call
 * may live in the __se_/__do_ helper symbols; accept both. If no ranges were
 * resolved at all, keep the legacy global kprobe behavior.
 */
static bool kp_syscall_caller(unsigned long lr)
{
	unsigned int i;
	bool any = false;

	for (i = 0; i < HOOKED_SYSCALL_COUNT; i++) {
		if (!raw_callsite_widths[i])
			continue;
		any = true;
		if (lr >= raw_callsites[i] &&
		    lr < raw_callsites[i] + raw_callsite_widths[i])
			return true;
	}
	for (i = 0; i < countof(kp_helper_addrs); i++) {
		if (!kp_helper_widths[i])
			continue;
		any = true;
		if (lr >= kp_helper_addrs[i] &&
		    lr < kp_helper_addrs[i] + kp_helper_widths[i])
			return true;
	}
	return !any;
}

// struct user_struct *find_user(kuid_t uid)
static int kp_find_user_pre(struct kprobe *p, struct pt_regs *regs)
{
	kuid_t *p_uid = (kuid_t *)&PT_REGS_PARM1(regs);

	if (!kp_syscall_caller((unsigned long)PT_REGS_RET(regs)))
		return 0;

	*(int *)p_uid = (int)fgp_getpriority_query_uid(*(int *)p_uid);

	return 0;
}

static __init int getpriority_kp_init(void)
{
	kp_resolve_helper_ranges();
	kp_find_user = init_kprobe("find_user", (kprobe_pre_handler_t)kp_find_user_pre);
	if (!kp_find_user)
		return -EAGAIN;

	pr_debug("%s: kp armed: 0x%lx\n", __func__, (uintptr_t)kp_find_user);
	return 0;
}

static int getpriority_kp_exit(void)
{
	if (!!kp_find_user)
		pr_debug("%s: disarming kp: 0x%lx\n", __func__, (uintptr_t)kp_find_user);

	destroy_kprobe(&kp_find_user);
	return 0;
}
