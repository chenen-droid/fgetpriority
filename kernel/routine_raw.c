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

/*
 * Each syscall can have its find_user() call in the syscall wrapper or in an
 * __se_/__do_ helper depending on how the kernel was built.  Coverage is
 * required per syscall family; missing names are simply skipped.
 */
static const char *const find_user_caller_families[][3] = {
	{ SYS_PREFIX "sys_getpriority", "__se_sys_getpriority",
	  "__do_sys_getpriority" },
	{ SYS_PREFIX "sys_setpriority", "__se_sys_setpriority",
	  "__do_sys_setpriority" },
	{ SYS_PREFIX "sys_ioprio_set", "__se_sys_ioprio_set",
	  "__do_sys_ioprio_set" },
	{ SYS_PREFIX "sys_ioprio_get", "__se_sys_ioprio_get",
	  "__do_sys_ioprio_get" },
};
#define FIND_USER_FAMILY_COUNT countof(find_user_caller_families)

/* set*uid credential-change families used for birth identity tags. */
struct fgp_uid_family {
	const char *sys_fn;
	const char *arm64_fn;
	const char *uid16_fn;
};

static const struct fgp_uid_family commit_cred_families[] = {
	{ "__sys_setuid", "__arm64_sys_setuid", "__arm64_sys_setuid16" },
	{ "__sys_setreuid", "__arm64_sys_setreuid", "__arm64_sys_setreuid16" },
	{ "__sys_setresuid", "__arm64_sys_setresuid",
	  "__arm64_sys_setresuid16" },
	{ "__sys_setfsuid", "__arm64_sys_setfsuid",
	  "__arm64_sys_setfsuid16" },
};
#define COMMIT_CRED_FAMILY_COUNT countof(commit_cred_families)

#define FGP_RAW_MAX_RANGES 40u

struct fgp_sym_info {
	uintptr_t addr;
	size_t size;
};

struct fgp_raw_range {
	uintptr_t addr;
	size_t size;
	unsigned int sites;
};

struct fgp_raw_group {
	uintptr_t orig_addr;
	uintptr_t alt_addr;
	uintptr_t hook_addr;
	struct fgp_raw_range ranges[FGP_RAW_MAX_RANGES];
	unsigned int range_count;
	unsigned int total_sites;
};

static struct fgp_raw_group raw_find_group;
static struct fgp_raw_group raw_commit_group;

/*
 * Caller ranges resolved for the hooked syscalls.  Kept even if raw patching
 * is rolled back so the kprobe fallback can still restrict itself to the
 * hooked syscall callers.
 */
static struct fgp_sym_info fgp_syscall_caller_ranges[FGP_RAW_MAX_RANGES];
static unsigned int fgp_syscall_caller_range_count;

static void fgp_record_syscall_range(uintptr_t addr, size_t size)
{
	unsigned int i;

	if (!addr || !size)
		return;
	for (i = 0; i < fgp_syscall_caller_range_count; i++) {
		if (fgp_syscall_caller_ranges[i].addr == addr)
			return;
	}
	if (fgp_syscall_caller_range_count >= FGP_RAW_MAX_RANGES)
		return;
	fgp_syscall_caller_ranges[fgp_syscall_caller_range_count].addr = addr;
	fgp_syscall_caller_ranges[fgp_syscall_caller_range_count].size = size;
	fgp_syscall_caller_range_count++;
}

static bool fgp_syscall_caller_range(unsigned long lr, bool *any)
{
	unsigned int i;

	for (i = 0; i < fgp_syscall_caller_range_count; i++) {
		const struct fgp_sym_info *range =
			&fgp_syscall_caller_ranges[i];

		if (any)
			*any = true;
		if (lr >= range->addr && lr < range->addr + range->size)
			return true;
	}
	return false;
}

/* LTO/CFI symbol alias matching, adapted from the kernel's naming rules. */
static bool fgp_is_lto_hash32(const char *p, const char **end)
{
	size_t i;

	if (*p != '$')
		return false;
	p++;
	for (i = 0; i < 32u; i++) {
		const char c = p[i];

		if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
			return false;
	}
	*end = p + 32u;
	return true;
}

static bool fgp_is_llvm_lto_suffix(const char *p, const char *tail)
{
	const char *after_hash = NULL;
	bool matched = false;

	if (fgp_is_lto_hash32(p, &after_hash)) {
		p = after_hash;
		matched = true;
	}
	if (strncmp(p, ".llvm.", 6) == 0) {
		p += 6;
		if (*p < '0' || *p > '9')
			return false;
		while (*p >= '0' && *p <= '9')
			p++;
		matched = true;
	}
	if (!matched)
		return false;
	return tail ? strcmp(p, tail) == 0 : *p == '\0';
}

static bool fgp_is_lto_alias(const char *sym, const char *base, size_t base_len)
{
	static const char cold[] = ".cold";
	const size_t cold_len = sizeof(cold) - 1u;

	if (!sym || !base || base_len == 0)
		return false;
	if (strncmp(sym, base, base_len) == 0 &&
	    fgp_is_llvm_lto_suffix(sym + base_len, NULL))
		return true;
	if (base_len > cold_len &&
	    strcmp(base + base_len - cold_len, cold) == 0) {
		const size_t stem_len = base_len - cold_len;

		if (strncmp(sym, base, stem_len) == 0 &&
		    fgp_is_llvm_lto_suffix(sym + stem_len, cold))
			return true;
	}
	return false;
}

static bool fgp_is_lto_cfi_jt_alias(const char *sym, const char *base,
				    size_t base_len)
{
	if (!sym || !base || base_len == 0)
		return false;
	return strncmp(sym, base, base_len) == 0 &&
	       fgp_is_llvm_lto_suffix(sym + base_len, ".cfi_jt");
}

#define FGP_HINT_NOP 0xd503201fu
#define FGP_HINT_BTI_C 0xd503245fu

static bool fgp_is_b_target(uintptr_t pc, u32 insn, uintptr_t target)
{
	if ((insn & 0xFC000000u) != 0x14000000u)
		return false;
	return arm64_branch_target(pc, insn) == target;
}

static bool fgp_is_cfi_jt_to(uintptr_t jt, uintptr_t orig)
{
	u32 insns[2] = { 0, 0 };

	if (!jt || !orig || jt == orig || (jt & 3u) || (orig & 3u))
		return false;
	if (copy_from_kernel_nofault(&insns[0], (const void *)jt,
				     sizeof(insns[0])))
		return false;
	if (fgp_is_b_target(jt, insns[0], orig))
		return true;
	if (insns[0] != FGP_HINT_BTI_C && insns[0] != FGP_HINT_NOP)
		return false;
	if (copy_from_kernel_nofault(&insns[1], (const void *)(jt + 4),
				     sizeof(insns[1])))
		return false;
	return fgp_is_b_target(jt + 4, insns[1], orig);
}

struct fgp_find_ctx {
	const char *name;
	size_t name_len;
	uintptr_t addr;
	uintptr_t next;
	uintptr_t lto_addr;
	uintptr_t lto_next;
	uintptr_t lto_cfi_addr;
	bool prefer_cfi;
	bool allow_lto;
	bool lto_ambiguous;
	bool lto_cfi_ambiguous;
	bool feature_scan;
	bool seen_cold;
	bool seen_lto;
};

/* -1 unknown, 0 absent, 1 present. */
static int fgp_has_cold_syms = -1;
static int fgp_has_lto_syms = -1;

static int fgp_find_symbol_cb(void *data, const char *name, unsigned long addr)
{
	struct fgp_find_ctx *ctx = data;

	if (ctx->feature_scan && name) {
		if (!ctx->seen_cold && strstr(name, ".cold"))
			ctx->seen_cold = true;
		if (!ctx->seen_lto &&
		    (strstr(name, ".llvm.") || strchr(name, '$')))
			ctx->seen_lto = true;
	}

	if (ctx->addr && addr > ctx->addr && (!ctx->next || addr < ctx->next))
		ctx->next = addr;
	if (ctx->lto_addr && addr > ctx->lto_addr &&
	    (!ctx->lto_next || addr < ctx->lto_next))
		ctx->lto_next = addr;

	if (!ctx->addr && name) {
		if (ctx->prefer_cfi) {
			if (strncmp(name, ctx->name, ctx->name_len) == 0 &&
			    strcmp(name + ctx->name_len, ".cfi_jt") == 0)
				ctx->addr = addr;
		} else if (strcmp(name, ctx->name) == 0) {
			ctx->addr = addr;
		}
	}

	if (ctx->allow_lto && name) {
		if (ctx->prefer_cfi) {
			if (fgp_is_lto_cfi_jt_alias(name, ctx->name,
						     ctx->name_len)) {
				if (!ctx->lto_cfi_addr)
					ctx->lto_cfi_addr = addr;
				else if (addr != ctx->lto_cfi_addr)
					ctx->lto_cfi_ambiguous = true;
			}
		} else if (!ctx->addr &&
			   fgp_is_lto_alias(name, ctx->name,
					    ctx->name_len)) {
			if (!ctx->lto_addr) {
				ctx->lto_addr = addr;
				ctx->lto_next = 0;
			} else if (addr != ctx->lto_addr) {
				ctx->lto_ambiguous = true;
			}
		}
	}
	return 0;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
static int fgp_find_symbol_cb_new(void *data, const char *name,
				  unsigned long addr)
{
	return fgp_find_symbol_cb(data, name, addr);
}
#else
static int fgp_find_symbol_cb_mod(void *data, const char *name,
				  struct module *mod, unsigned long addr)
{
	if (mod)
		return 0;
	return fgp_find_symbol_cb(data, name, addr);
}
#endif

#ifdef MODULE
static noinline __nocfi int fgp_call_kallsyms_walk(uintptr_t walk,
						   struct fgp_find_ctx *ctx)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
	int (*fn)(int (*)(void *, const char *, unsigned long), void *) =
		(void *)walk;

	return fn(fgp_find_symbol_cb_new, ctx);
#else
	int (*fn)(int (*)(void *, const char *, struct module *, unsigned long),
		  void *) = (void *)walk;

	return fn(fgp_find_symbol_cb_mod, ctx);
#endif
}
#endif

static int fgp_walk_kallsyms(struct fgp_find_ctx *ctx)
{
#ifdef MODULE
	uintptr_t walk = READ_ONCE(fgp_kallsyms_walk_fn);

	if (!walk)
		return -EOPNOTSUPP;
	return fgp_call_kallsyms_walk(walk, ctx);
#else
	(void)ctx;
	return -EOPNOTSUPP;
#endif
}

static int fgp_find_symbol(const char *name, struct fgp_find_ctx *ctx,
			   bool prefer_cfi, bool allow_lto)
{
	int rc;

	if (!name || !*name)
		return -EINVAL;
	memset(ctx, 0, sizeof(*ctx));
	ctx->name = name;
	ctx->name_len = strlen(name);
	ctx->prefer_cfi = prefer_cfi;
	ctx->allow_lto = allow_lto;
	ctx->feature_scan = READ_ONCE(fgp_has_cold_syms) < 0 ||
			    READ_ONCE(fgp_has_lto_syms) < 0;

	rc = fgp_walk_kallsyms(ctx);
	if (rc)
		return rc;
	if (ctx->feature_scan) {
		WRITE_ONCE(fgp_has_cold_syms, ctx->seen_cold ? 1 : 0);
		WRITE_ONCE(fgp_has_lto_syms, ctx->seen_lto ? 1 : 0);
	}
	if (prefer_cfi) {
		if (!ctx->addr && ctx->lto_cfi_addr &&
		    !ctx->lto_cfi_ambiguous)
			ctx->addr = ctx->lto_cfi_addr;
	} else if (!ctx->addr && ctx->lto_addr && !ctx->lto_ambiguous) {
		ctx->addr = ctx->lto_addr;
		ctx->next = ctx->lto_next;
	}
	if ((ctx->lto_ambiguous || ctx->lto_cfi_ambiguous) && !ctx->addr)
		return -ENOTUNIQ;
	return 0;
}

static uintptr_t fgp_lookup_cfi_jt(const char *name, uintptr_t orig)
{
	char cfi[128];
	uintptr_t jt = 0;
	int n;

	if (!name || !*name || !orig || (orig & 3u) || strchr(name, '.') ||
	    strchr(name, '$'))
		return 0;
	n = snprintf(cfi, sizeof(cfi), "%s.cfi_jt", name);
	if (n <= 0 || (size_t)n >= sizeof(cfi))
		return 0;
	jt = kallsyms_lookup_name(cfi);
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 1, 0)
	if (!jt) {
		struct fgp_find_ctx ctx;

		if (fgp_find_symbol(name, &ctx, true, true) == 0 && ctx.addr &&
		    ctx.addr != orig)
			jt = ctx.addr;
	}
#endif
	if (jt && fgp_is_cfi_jt_to(jt, orig))
		return jt;
	return 0;
}

static int fgp_resolve_symbol(const char *name, struct fgp_sym_info *out)
{
	struct fgp_find_ctx ctx;
	uintptr_t addr;
	size_t size;
	int rc;

	if (!out)
		return -EINVAL;
	out->addr = 0;
	out->size = 0;
	if (!name || !*name)
		return -EINVAL;

	addr = kallsyms_lookup_name(name);
	if (addr) {
		size = get_ksym_size(addr);
		if (size) {
			out->addr = addr;
			out->size = size;
			return 0;
		}
	}

	/*
	 * Only a kallsyms walk can find LTO-promoted aliases.  Skip it when
	 * an earlier walk proved the kernel has none (e.g. CONFIG_LTO_NONE).
	 */
	if (READ_ONCE(fgp_has_lto_syms) == 0)
		return -ENOENT;
	if (strstr(name, ".cold") && READ_ONCE(fgp_has_cold_syms) == 0)
		return -ENOENT;

	rc = fgp_find_symbol(name, &ctx, false, true);
	if (rc == -EOPNOTSUPP)
		return -ENOENT;
	if (rc)
		return rc;
	if (!ctx.addr)
		return -ENOENT;

	size = get_ksym_size(ctx.addr);
	if (!size && ctx.next > ctx.addr)
		size = ctx.next - ctx.addr;
	if (!size)
		return -ENOENT;
	out->addr = ctx.addr;
	out->size = size;
	return 0;
}

static void fgp_raw_group_init(struct fgp_raw_group *group, uintptr_t orig_addr,
			       uintptr_t alt_addr, uintptr_t hook_addr)
{
	memset(group, 0, sizeof(*group));
	group->orig_addr = orig_addr;
	group->alt_addr = alt_addr;
	group->hook_addr = hook_addr;
}

static int fgp_raw_patch_range(struct fgp_raw_group *group, uintptr_t addr,
			       size_t size, unsigned int *sites_out)
{
	unsigned int i, patched = 0;
	int rc;

	if (sites_out)
		*sites_out = 0;
	for (i = 0; i < group->range_count; i++) {
		if (group->ranges[i].addr == addr) {
			if (sites_out)
				*sites_out = group->ranges[i].sites;
			return 0;
		}
	}
	if (group->range_count >= FGP_RAW_MAX_RANGES)
		return -E2BIG;

	i = group->range_count++;
	group->ranges[i].addr = addr;
	group->ranges[i].size = size;
	group->ranges[i].sites = 0;

	rc = arm64_b_or_bl_patch_alt(addr, size, group->orig_addr,
				     group->alt_addr, group->hook_addr,
				     &patched);
	group->ranges[i].sites = patched;
	group->total_sites += patched;
	if (sites_out)
		*sites_out = patched;
	if (rc == -ENOENT)
		return 0;
	return rc;
}

static int fgp_raw_patch_caller(struct fgp_raw_group *group, const char *name,
				unsigned int *sites_out)
{
	struct fgp_sym_info sym;
	unsigned int sites = 0, more = 0;
	int rc;

	if (sites_out)
		*sites_out = 0;
	rc = fgp_resolve_symbol(name, &sym);
	if (rc)
		return rc;
	if (group == &raw_find_group)
		fgp_record_syscall_range(sym.addr, sym.size);

	rc = fgp_raw_patch_range(group, sym.addr, sym.size, &more);
	if (rc)
		return rc;
	sites += more;

	if (!strstr(name, ".cold")) {
		char cold[128];
		int n = snprintf(cold, sizeof(cold), "%s.cold", name);

		if (n > 0 && (size_t)n < sizeof(cold)) {
			struct fgp_sym_info csym;
			int crc = fgp_resolve_symbol(cold, &csym);

			if (crc == 0) {
				if (group == &raw_find_group)
					fgp_record_syscall_range(csym.addr,
								 csym.size);
				crc = fgp_raw_patch_range(group, csym.addr,
							  csym.size, &more);
				if (crc)
					return crc;
				sites += more;
			} else if (crc != -ENOENT) {
				return crc;
			}
		}
	}
	if (sites_out)
		*sites_out = sites;
	return 0;
}

static bool fgp_range_has_branch_to(uintptr_t addr, size_t size,
				    uintptr_t target, uintptr_t alt_target)
{
	size_t off;

	if (!addr || !size || !target)
		return false;
	for (off = 0; off + sizeof(u32) <= size; off += sizeof(u32)) {
		u32 insn;
		uintptr_t dst;

		if (copy_from_kernel_nofault(&insn, (const void *)(addr + off),
					     sizeof(insn)))
			continue;
		if ((insn & 0xFC000000u) != 0x14000000u &&
		    (insn & 0xFC000000u) != 0x94000000u)
			continue;
		dst = arm64_branch_target(addr + off, insn);
		if (dst == target || (alt_target && dst == alt_target))
			return true;
	}
	return false;
}

static int fgp_raw_restore_group(struct fgp_raw_group *group)
{
	unsigned int i;
	int first_err = 0;

	for (i = 0; i < group->range_count; i++) {
		const struct fgp_raw_range *range = &group->ranges[i];
		int ret;

		ret = arm64_b_or_bl_patch_alt(range->addr, range->size,
					      group->hook_addr, 0,
					      group->orig_addr, NULL);
		pr_debug("%s: restore 0x%lx ret: %d\n", __func__, range->addr,
			 ret);
		if (ret && ret != -ENOENT) {
			pr_err("%s: restore 0x%lx failed: %d\n", __func__,
			       range->addr, ret);
			if (!first_err)
				first_err = ret;
		}
	}
	if (!first_err) {
		group->range_count = 0;
		group->total_sites = 0;
	} else {
		pr_err("%s: restore incomplete, residual sites %u\n", __func__,
		       group->total_sites);
	}
	return first_err;
}

#ifdef MODULE
/* Some module code may still be reachable until restore completes. */
static bool raw_hooks_residual(void)
{
	return raw_find_group.total_sites != 0 ||
	       raw_commit_group.total_sites != 0;
}
#endif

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

/*
 * Install the birth-tag hook when every set*uid family is visible and covered.
 * A syscall wrapper is covered when it calls the patched __sys_* function (or
 * branches to it), or when the wrapper itself has a patchable commit_creds()
 * call site because ThinLTO inlined __sys_* into it.  A missing wrapper is
 * fine only when the shared __sys_* function is patched; a present but
 * uncovered wrapper disables birth tags rather than silently missing it.
 */
static int fgp_commit_family_patch(const struct fgp_uid_family *family)
{
	struct fgp_sym_info sys_info, arm_info, uid16_info;
	unsigned int sys_sites = 0, arm_sites = 0, uid16_sites = 0;
	uintptr_t sys_alt = 0;
	bool sys_exists = false, arm_exists = false, uid16_exists = false;
	bool arm_ok, uid16_ok;
	int rc;

	rc = fgp_resolve_symbol(family->sys_fn, &sys_info);
	if (rc == 0) {
		sys_exists = true;
		rc = fgp_raw_patch_caller(&raw_commit_group, family->sys_fn,
					  &sys_sites);
		if (rc)
			return rc;
		sys_alt = fgp_lookup_cfi_jt(family->sys_fn, sys_info.addr);
	} else if (rc != -ENOENT) {
		return rc;
	}

	rc = fgp_resolve_symbol(family->arm64_fn, &arm_info);
	if (rc == 0) {
		arm_exists = true;
		rc = fgp_raw_patch_caller(&raw_commit_group, family->arm64_fn,
					  &arm_sites);
		if (rc)
			return rc;
	} else if (rc != -ENOENT) {
		return rc;
	}

	rc = fgp_resolve_symbol(family->uid16_fn, &uid16_info);
	if (rc == 0) {
		uid16_exists = true;
		rc = fgp_raw_patch_caller(&raw_commit_group, family->uid16_fn,
					  &uid16_sites);
		if (rc)
			return rc;
	} else if (rc != -ENOENT) {
		return rc;
	}

	if (!arm_exists)
		arm_ok = sys_sites > 0;
	else if (arm_sites > 0)
		arm_ok = true;
	else
		arm_ok = sys_exists && sys_sites > 0 &&
			 fgp_range_has_branch_to(arm_info.addr, arm_info.size,
						 sys_info.addr, sys_alt);

	if (!uid16_exists)
		uid16_ok = true;
	else if (uid16_sites > 0)
		uid16_ok = true;
	else
		uid16_ok = sys_exists && sys_sites > 0 &&
			   fgp_range_has_branch_to(uid16_info.addr,
						   uid16_info.size,
						   sys_info.addr, sys_alt);

	if (!arm_ok || !uid16_ok) {
		pr_warn("%s: %s coverage incomplete (sys=%u arm64=%u uid16=%u)\n",
			__func__, family->sys_fn, sys_sites, arm_sites,
			uid16_sites);
		return -ENOENT;
	}
	return 0;
}

static int getpriority_commit_hook_init(void)
{
	uintptr_t symbol_addr;
	uintptr_t hook_p;
	unsigned int i;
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

	fgp_raw_group_init(&raw_commit_group, symbol_addr,
			   fgp_lookup_cfi_jt("commit_creds", symbol_addr), hook_p);
	for (i = 0; i < COMMIT_CRED_FAMILY_COUNT; i++) {
		ret = fgp_commit_family_patch(&commit_cred_families[i]);
		if (ret)
			goto fail;
	}
	if (!raw_commit_group.total_sites) {
		pr_warn("%s: no commit_creds callsites patched\n", __func__);
		ret = -ENOENT;
		goto fail;
	}
	fgp_tag_enable(true);
	return 0;

fail:
	fgp_raw_restore_group(&raw_commit_group);
	return ret;
}

static int getpriority_find_user_hook_init(uintptr_t symbol_addr,
					   uintptr_t hook_p)
{
	unsigned int i, j;
	int ret;

#ifdef MODULE
	uintptr_t aux_addr = kallsyms_lookup_name("free_uid");
	uintptr_t gp_free_stub_p;

	if (!aux_addr)
		return -ENOENT;
	gp_free_stub_p = kernel_function_lookup(gp_free_uid);
	if (!gp_free_stub_p)
		return -ENOENT;
	ret = arm64_b_or_bl_patch(hook_p, get_ksym_size(hook_p),
				  gp_free_stub_p, aux_addr);
	pr_debug("patch_hook: gp_free_uid ret: %d\n", ret);
	if (ret)
		return ret;
#endif

	fgp_raw_group_init(&raw_find_group, symbol_addr,
			   fgp_lookup_cfi_jt("find_user", symbol_addr), hook_p);
	for (i = 0; i < FIND_USER_FAMILY_COUNT; i++) {
		bool covered = false;

		for (j = 0; j < countof(find_user_caller_families[i]); j++) {
			unsigned int sites = 0;
			const char *name = find_user_caller_families[i][j];

			ret = fgp_raw_patch_caller(&raw_find_group, name,
						   &sites);
			if (ret == -ENOENT)
				continue;
			if (ret) {
				pr_warn("%s: patching %s failed: %d\n",
					__func__, name, ret);
				fgp_raw_restore_group(&raw_find_group);
				return ret;
			}
			if (sites)
				covered = true;
		}
		if (!covered) {
			pr_warn("%s: syscall family %s uncovered\n", __func__,
				find_user_caller_families[i][0]);
			fgp_raw_restore_group(&raw_find_group);
			return -ENOENT;
		}
	}
	if (!raw_find_group.total_sites) {
		fgp_raw_restore_group(&raw_find_group);
		return -ENOENT;
	}
	return 0;
}

static __init int getpriority_hook_init(void)
{
	uintptr_t symbol_addr = kallsyms_lookup_name("find_user");
	uintptr_t hook_p;
	int ret;

	if (!symbol_addr)
		return -ENOENT;

	hook_p = kernel_function_lookup(gphook_find_user);
	if (!hook_p)
		return -ENOENT;

	ret = raw_patch_self_call(hook_p, symbol_addr);
	if (ret)
		return ret;

	ret = getpriority_find_user_hook_init(symbol_addr, hook_p);
	if (ret)
		return ret;

	/*
	 * Birth identity tags are optional relative to find_user hiding: if the
	 * running kernel lacks a patchable or fully covered commit_creds call
	 * site we keep the find_user hook and fall back to UID-derived caller
	 * classification.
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
	int err = 0;
	int ret;

	if (!raw_find_group.total_sites && !raw_commit_group.total_sites)
		return 0;

	if (raw_find_group.total_sites) {
		ret = fgp_raw_restore_group(&raw_find_group);
		if (ret) {
			pr_err("%s: find_user cleanup incomplete: %d\n",
			       __func__, ret);
			err = ret;
		}
	}
	if (raw_commit_group.total_sites) {
		ret = fgp_raw_restore_group(&raw_commit_group);
		if (ret) {
			pr_err("%s: commit_creds cleanup incomplete: %d\n",
			       __func__, ret);
			if (!err)
				err = ret;
		}
	}
	return err;
}
