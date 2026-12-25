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

/*
 * The recursive call below is patched at init time to target the native
 * find_user().  Hidden queries are turned into an absent hash-bucket walk
 * by masking the UID (bit 30), so the visible and hidden paths execute the
 * same native lookup; if the masked UID somehow still resolves (a real UID
 * with bit 30 set), drop the reference and report absence.
 */
KEEP_SYMBOL_NO_TAIL struct user_struct *gphook_find_user(kuid_t uid)
{
	unsigned int original = (unsigned int)__kuid_val(uid);
	unsigned int replacement = fgp_getpriority_replacement((int)original);
	unsigned int query = fgp_select_u32(replacement, original, replacement);
	struct user_struct *ret = gphook_find_user(KUIDT_INIT(query));
	struct user_struct *drop;

	asm volatile("" : "+r"(ret));
	drop = (struct user_struct *)fgp_select_ulong((unsigned long)ret, 0ul,
						      replacement);
	if (unlikely(drop)) {
		gp_free_uid(drop);
		return nullptr;
	}
	return ret;
}

/*
 * commit_creds() hook installed on the set*uid syscall call sites.  The
 * recursive call is patched to the native commit_creds(); after a successful
 * credential change, record the birth identity tag on the calling task.
 */
KEEP_SYMBOL_NO_TAIL int gphook_commit_creds(struct cred *new)
{
	unsigned int before = (unsigned int)__kuid_val(current_fsuid());
	unsigned int after = new ? (unsigned int)__kuid_val(new->fsuid) : before;
	int ret = gphook_commit_creds(new);

	asm volatile("" : "+r"(ret));
	if (!ret)
		fgp_tag_after_commit(before, after);
	return ret;
}

#pragma GCC diagnostic pop
#undef KEEP_SYMBOL_NO_TAIL

#ifdef CONFIG_MODULES
#define kernel_function_lookup(name) kallsyms_lookup_name(#name)
#else
#define kernel_function_lookup(name) ({ 						\
	pr_debug("kernel_function_lookup: %s addr: 0x%lx\n", #name, (uintptr_t)&name);	\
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

static const char *const commit_creds_callers[] = {
	"__sys_setuid",
	"__sys_setreuid",
	"__sys_setresuid",
	"__sys_setfsuid",
};
#define COMMIT_CREDS_CALLER_COUNT countof(commit_creds_callers)

static uintptr_t raw_find_user_addr;
static uintptr_t raw_callsites[HOOKED_SYSCALL_COUNT];
static size_t raw_callsite_widths[HOOKED_SYSCALL_COUNT];
static unsigned int raw_hook_mask;

static uintptr_t raw_commit_creds_addr;
static uintptr_t raw_commit_callsites[COMMIT_CREDS_CALLER_COUNT];
static size_t raw_commit_widths[COMMIT_CREDS_CALLER_COUNT];
static unsigned int raw_commit_mask;

#ifdef MODULE
static bool raw_hooks_residual(void)
{
	return raw_hook_mask != 0 || raw_commit_mask != 0;
}
#endif

static int raw_restore_group(const char *const *names, unsigned int count,
			     uintptr_t *callsites, size_t *widths,
			     unsigned int *mask, uintptr_t hook_addr,
			     uintptr_t orig_addr)
{
	int first_err = 0;
	unsigned int i;

	for (i = 0; i < count; i++) {
		int ret;

		if (!(*mask & (1U << i)))
			continue;
		ret = arm64_b_or_bl_patch(callsites[i], widths[i],
					  hook_addr, orig_addr);
		pr_debug("%s: restore %s ret: %d\n", __func__, names[i], ret);
		if (ret && ret != -ENOENT) {
			pr_err("%s: restore %s failed: %d\n", __func__,
			       names[i], ret);
			if (!first_err)
				first_err = ret;
			continue;
		}
		*mask &= ~(1U << i);
	}
	return first_err;
}

static int raw_resolve_group(const char *const *names, unsigned int count,
			     uintptr_t *callsites, size_t *widths)
{
	unsigned int i;

	for (i = 0; i < count; i++) {
		uintptr_t callsite = kallsyms_lookup_name(names[i]);
		size_t width;

		if (!callsite) {
			pr_err("%s: symbol %s not found\n", __func__, names[i]);
			return -ENOENT;
		}
		width = get_ksym_size(callsite);
		if (!width) {
			pr_err("%s: cannot resolve size of %s\n", __func__,
			       names[i]);
			return -ENOENT;
		}
		callsites[i] = callsite;
		widths[i] = width;
	}
	return 0;
}

static int raw_patch_group(const char *const *names, unsigned int count,
			   uintptr_t *callsites, size_t *widths,
			   unsigned int *mask, uintptr_t orig_addr,
			   uintptr_t hook_addr)
{
	unsigned int i;

	for (i = 0; i < count; i++) {
		int ret;

		*mask |= 1U << i;
		ret = arm64_b_or_bl_patch(callsites[i], widths[i],
					  orig_addr, hook_addr);
		pr_debug("%s: patch %s ret: %d\n", __func__, names[i], ret);
		if (ret) {
			pr_err("%s: patch %s failed: %d, rolling back\n",
			       __func__, names[i], ret);
			raw_restore_group(names, count, callsites, widths, mask,
					  hook_addr, orig_addr);
			return ret;
		}
	}
	return 0;
}

static int raw_restore_external_callsites(void)
{
	int err = 0;

	if (raw_hook_mask) {
		err = raw_restore_group(hooked_syscall_names,
					HOOKED_SYSCALL_COUNT, raw_callsites,
					raw_callsite_widths, &raw_hook_mask,
					(uintptr_t)&gphook_find_user,
					raw_find_user_addr);
		if (err)
			pr_err("%s: find_user cleanup incomplete, residual mask 0x%x\n",
			       __func__, raw_hook_mask);
	}
	if (raw_commit_mask) {
		int ret = raw_restore_group(commit_creds_callers,
					    COMMIT_CREDS_CALLER_COUNT,
					    raw_commit_callsites,
					    raw_commit_widths, &raw_commit_mask,
					    (uintptr_t)&gphook_commit_creds,
					    raw_commit_creds_addr);

		if (ret) {
			pr_err("%s: commit_creds cleanup incomplete, residual mask 0x%x\n",
			       __func__, raw_commit_mask);
			if (!err)
				err = ret;
		}
	}
	return err;
}

static int raw_patch_self_call(uintptr_t hook_fn, uintptr_t real_fn)
{
	size_t hook_sz;
	int ret;

	if (!hook_fn || !real_fn)
		return -ENOENT;
	hook_sz = get_ksym_size(hook_fn);
	if (!hook_sz)
		return -ENOENT;
	ret = arm64_b_or_bl_patch(hook_fn, hook_sz, hook_fn, real_fn);
	pr_debug("patch_hook: self-call ret: %d\n", ret);
	return ret;
}

static int getpriority_commit_hook_init(void)
{
	uintptr_t symbol_addr;
	uintptr_t hook_p;
	int ret;

	symbol_addr = kallsyms_lookup_name("commit_creds");
	if (!symbol_addr) {
		pr_warn("commit_creds symbol not found, birth tags disabled\n");
		return -ENOENT;
	}
	hook_p = kernel_function_lookup(gphook_commit_creds);
	if (!hook_p) {
		pr_warn("gphook_commit_creds address unavailable\n");
		return -ENOENT;
	}
	ret = raw_patch_self_call(hook_p, symbol_addr);
	if (ret) {
		pr_warn("commit_creds self patch failed: %d\n", ret);
		return ret;
	}
	ret = raw_resolve_group(commit_creds_callers,
				COMMIT_CREDS_CALLER_COUNT,
				raw_commit_callsites, raw_commit_widths);
	if (ret)
		return ret;
	ret = raw_patch_group(commit_creds_callers,
			      COMMIT_CREDS_CALLER_COUNT,
			      raw_commit_callsites, raw_commit_widths,
			      &raw_commit_mask, symbol_addr, hook_p);
	if (ret)
		return ret;
	raw_commit_creds_addr = symbol_addr;
	fgp_tag_enable(true);
	return 0;
}

static __init int getpriority_hook_init(void)
{
	uintptr_t symbol_addr = kallsyms_lookup_name("find_user");
	uintptr_t hook_p;
	int ret;

	if (!symbol_addr)
		return -ENOENT;
	raw_find_user_addr = symbol_addr;

	hook_p = kernel_function_lookup(gphook_find_user);
	if (!hook_p)
		return -ENOENT;

	ret = raw_patch_self_call(hook_p, symbol_addr);
	if (ret)
		return ret;

#ifdef MODULE
	{
		uintptr_t symbol_addr2 = kallsyms_lookup_name("free_uid");
		uintptr_t gp_free_stub_p;

		if (!symbol_addr2)
			return -ENOENT;
		gp_free_stub_p = kernel_function_lookup(gp_free_uid);
		if (!gp_free_stub_p)
			return -ENOENT;
		ret = arm64_b_or_bl_patch(hook_p, get_ksym_size(hook_p),
					  gp_free_stub_p, symbol_addr2);
		pr_debug("patch_hook: gp_free_uid ret: %d\n", ret);
		if (ret)
			return ret;
	}
#endif

	ret = raw_resolve_group(hooked_syscall_names, HOOKED_SYSCALL_COUNT,
				raw_callsites, raw_callsite_widths);
	if (ret)
		return ret;

	ret = raw_patch_group(hooked_syscall_names, HOOKED_SYSCALL_COUNT,
			      raw_callsites, raw_callsite_widths,
			      &raw_hook_mask, symbol_addr, hook_p);
	if (ret)
		return ret;

	/*
	 * Birth identity tags are optional relative to find_user hiding: if the
	 * running kernel lacks a patchable commit_creds callsite we keep the
	 * find_user hook and fall back to UID-derived caller classification.
	 */
	ret = getpriority_commit_hook_init();
	if (ret) {
		pr_warn("%s: commit_creds hook unavailable (%d); continuing without birth tags\n",
			__func__, ret);
		fgp_tag_enable(false);
	}

	pr_debug("%s: ok!\n", __func__);
	return 0;
}

static int getpriority_hook_exit(void)
{
	if (!raw_hook_mask && !raw_commit_mask)
		return 0;

	if (!raw_find_user_addr && !raw_commit_creds_addr)
		return -ENOENT;

	return raw_restore_external_callsites();
}
