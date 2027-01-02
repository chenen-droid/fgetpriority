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

#pragma once

#include <linux/mm.h>
#include <linux/thread_info.h>

#ifdef MODULE
/*
 * kallsyms-resolved pointers are called through a __nocfi wrapper, matching
 * the other bootstrap helpers: on CFI kernels the slowpath check expects a
 * CFI jump table target, while kallsyms returns the plain function address.
 */
static noinline __nocfi long fgp_copy_from_user_nofault(void *dst,
						       const void __user *src,
						       size_t size)
{
	long (*fn)(void *, const void __user *, size_t) =
		READ_ONCE(fgp_copy_from_user_nofault_fn);

	if (unlikely(!fn))
		return -EFAULT;
	return fn(dst, src, size);
}
#else
static __always_inline long fgp_copy_from_user_nofault(void *dst,
						       const void __user *src,
						       size_t size)
{
	return copy_from_user_nofault(dst, src, size);
}
#endif

#define MIN_APP_PROCESS_UID		10000
#define MAX_APP_PROCESS_UID		19999
#define MAX_DOMAIN_PROCESS_UID		39999
#define MIN_ISOLATED_PROCESS_UID	90000
#define MAX_ISOLATED_PROCESS_UID	99999

static const int AID_USER_OFFSET = 100000;

/* (uid_t)-1 is unmappable; unlike an isolated UID, it cannot own tasks. */
#define HIDDEN_PRIORITY_UID (-1)

/*
 * Bit 30 sits above 2 * UIDHASH_BITS for every Linux UIDHASH_BITS (<= 15),
 * so __uidhashfn(uid | FGP_POLICY_UID_MASK_BIT) == __uidhashfn(uid) while
 * the masked UID never matches a real user_struct or INVALID_UID.  Hidden
 * lookups therefore take the same native find_user() hash-bucket walk as a
 * genuinely absent UID instead of an extra free_uid()/NULL path.
 */
#define FGP_POLICY_UID_MASK_BIT (1u << 30)

static __always_inline bool is_seccomp_enabled(void)
{
	return (fgp_task_flags_read(fgp_current()) & (1UL << TIF_SECCOMP)) != 0;
}

/*
 * Reduce a global kuid to its Android appId.  Multi-user UIDs are reduced
 * modulo AID_USER_OFFSET, and the sandbox/pcc domains (20000..39999) fold
 * onto the owning app (10000..19999) as new_off % 10000.  The modulo and
 * domain fold are computed unconditionally and selected with csel so no
 * branch reveals whether a UID sits across the 10000/20000/40000 boundaries.
 */
static __always_inline int getpriority_normalize_appid(int uid)
{
	unsigned int off = (unsigned int)uid % 100000u;
	unsigned int folded = 10000u + (off % 10000u);
	unsigned int in_domain = (unsigned int)(off >= 10000u) &
				 (unsigned int)(off < 40000u);

	return (int)fgp_select_u32(folded, off, in_domain);
}

/*
 * Map an isolated-process caller back to its owning app through the
 * app_zygote parent.  Services started with useAppZygote=true are forked
 * from an app_zygote process whose UID is the host app's UID, so the real
 * parent's appId identifies the caller.  Returns 0 when the parent is not
 * an app process.
 */
static __always_inline int getpriority_isolated_owner_appid(void)
{
	struct task_struct *parent;
	int owner = 0;

	rcu_read_lock();
	parent = fgp_task_real_parent(fgp_current());
	if (parent) {
		int parent_uid = fgp_task_uid_val(parent);
		int parent_appid = getpriority_normalize_appid(parent_uid);

		if (parent_appid >= MIN_APP_PROCESS_UID &&
		    parent_appid <= MAX_APP_PROCESS_UID)
			owner = parent_appid;
	}
	rcu_read_unlock();

	return owner;
}

/*
 * Last-resort owner lookup for isolated services forked directly from
 * zygote (useAppZygote=false).  Android sets argv[0] to the package/process
 * name (e.g. "com.example:svc"), which the userspace daemon maps back to an
 * appId in the package-name table.  getpriority() runs under rcu_read_lock,
 * so the copy must be nofault and never sleep.
 */
static __always_inline int getpriority_cmdline_appid(void)
{
	char buf[64];
	struct mm_struct *mm = fgp_task_mm(fgp_current());
	unsigned long start, end;
	size_t len;
	int i;

	if (!mm)
		return 0;
	start = fgp_mm_arg_start(mm);
	end = fgp_mm_arg_end(mm);
	if (!start || end <= start)
		return 0;
	len = (size_t)(end - start);
	if (len >= sizeof(buf))
		len = sizeof(buf) - 1;
	memset(buf, 0, sizeof(buf));
	if (fgp_copy_from_user_nofault(buf, (const void __user *)start, len) != 0)
		return 0;
	buf[sizeof(buf) - 1] = '\0';
	for (i = 0; i < (int)sizeof(buf) - 1; i++) {
		if (buf[i] == '\0' || buf[i] == ':' || buf[i] == ' ')
			break;
	}
	if (i <= 0)
		return 0;
	return (int)fgp_policy_appid_by_name(buf, (unsigned int)i);
}

/*
 * Birth-identity tags only matter for isolated processes: a normal app or
 * system/root process has an authoritative UID.  Consulting a stale tag for
 * a root or privileged process forked from an app would make it look like
 * that app to the policy and path guards.
 */
static __always_inline int getpriority_caller_appid(int caller_uid)
{
	int appid = getpriority_normalize_appid(caller_uid);

	if (appid < MIN_ISOLATED_PROCESS_UID ||
	    appid > MAX_ISOLATED_PROCESS_UID)
		return appid;

	if (fgp_tag_active()) {
		unsigned int tag = fgp_tag_current();

		if (tag) {
			unsigned int tagged = (unsigned int)MIN_APP_PROCESS_UID +
					      tag - 1u;

			if (tagged >= MIN_APP_PROCESS_UID &&
			    tagged <= MAX_APP_PROCESS_UID)
				return (int)tagged;
		}
	}
	{
		int owner = getpriority_isolated_owner_appid();

		if (!owner) {
			owner = getpriority_cmdline_appid();
			if (owner)
				fgp_tag_name_pending((unsigned int)owner);
		}
		if (owner)
			return owner;
	}
	return appid;
}

/*
 * Return 0 when the query is allowed to proceed unchanged, or the masked
 * UID (target | FGP_POLICY_UID_MASK_BIT) that native find_user() will treat
 * as absent.  All target UIDs of a ruled caller execute the same policy
 * lookup and branchless selects; hidden and visible queries take the same
 * native find_user() path.
 */
static __always_inline unsigned int fgp_getpriority_replacement(int who)
{
	int caller_uid = fgp_task_uid_val(fgp_current());
	unsigned int target = (unsigned int)who;
	int caller_appid = getpriority_caller_appid(caller_uid);
	int target_appid;
	unsigned int hidden;
	unsigned int eligible;
	unsigned int mask;

	/*
	 * Callers without any HMA rule cannot hide anything.  The bitmap is a
	 * lock-free superset published with the policy, so this fast exit only
	 * skips work for callers that are known to have no rules while active
	 * callers keep the uniform fixed-step target path.
	 */
	if (!fgp_policy_caller_has_rules((unsigned int)caller_appid))
		return 0;

	target_appid = getpriority_normalize_appid((int)target);
	hidden = (unsigned int)fgp_policy_should_hide(
		(unsigned int)caller_appid, (unsigned int)target_appid);
	eligible = (unsigned int)is_seccomp_enabled() &
		   (unsigned int)(caller_appid != target_appid) &
		   (unsigned int)(caller_appid >= MIN_APP_PROCESS_UID) &
		   (unsigned int)(caller_appid <= MAX_APP_PROCESS_UID) &
		   (unsigned int)(target_appid >= MIN_APP_PROCESS_UID) &
		   (unsigned int)(target_appid <= MAX_APP_PROCESS_UID);
	mask = fgp_barrier_u32(eligible & hidden);
	return fgp_select_u32(target | FGP_POLICY_UID_MASK_BIT, 0u, mask);
}

static __always_inline unsigned int fgp_getpriority_query_uid(int who)
{
	unsigned int original = (unsigned int)who;
	unsigned int replacement = fgp_getpriority_replacement(who);

	return fgp_select_u32(replacement, original, replacement);
}
