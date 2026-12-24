// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 \xx
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 *
 */

#pragma once

#define MIN_APP_PROCESS_UID      10000
#define MAX_APP_PROCESS_UID      19999
#define MIN_ISOLATED_PROCESS_UID 90000
#define MAX_ISOLATED_PROCESS_UID 99999

static const int AID_USER_OFFSET = 100000;

/* (uid_t)-1 is unmappable; unlike an isolated UID, it cannot own tasks. */
#define HIDDEN_PRIORITY_UID (-1)

#ifdef TIF_SECCOMP
#define is_seccomp_enabled() test_thread_flag(TIF_SECCOMP)
#else
#define is_seccomp_enabled() (!!current->seccomp.mode)
#endif

static __always_inline int getpriority_appid(int uid)
{
	/*
	 * Unconditional modulo compiles to a branchless sequence, so latency
	 * does not reveal whether a UID sits below a multi-user boundary.
	 * Negative (invalid) UIDs stay negative and fail the range check,
	 * matching the previous early-return behaviour.
	 */
	return uid % AID_USER_OFFSET;
}

/*
 * Map an isolated-process caller back to its owning app. Isolated services
 * started with useAppZygote=true are forked from an app_zygote process whose
 * UID is the host app's UID, so the real parent's appId identifies the
 * caller. Callers whose parent is not an app process (e.g. zygote for
 * useAppZygote=false isolated services) have no owner here and return 0;
 * they stay fail-open.
 */
static __always_inline int getpriority_isolated_owner_appid(void)
{
	struct task_struct *parent;
	int owner = 0;

	rcu_read_lock();
	parent = rcu_dereference(current->real_parent);
	if (parent) {
		int parent_uid = task_uid(parent).val;
		int parent_appid = getpriority_appid(parent_uid);

		if (parent_appid >= MIN_APP_PROCESS_UID &&
		    parent_appid <= MAX_APP_PROCESS_UID)
			owner = parent_appid;
	}
	rcu_read_unlock();

	return owner;
}

static __always_inline bool getpriority_should_swap(int who)
{
	/*
	 * kuid_t is already a global kernel UID; Android multi-user UIDs are
	 * userId * AID_USER_OFFSET + appId. Classify by appId so secondary-user
	 * system/isolated UIDs are not mistaken for package UIDs.
	 */
	int caller_uid = current_uid().val;
	int target_uid = who;
	int caller_appid = getpriority_appid(caller_uid);
	int target_appid = getpriority_appid(target_uid);
	int owner_appid = getpriority_isolated_owner_appid();
	bool isolated = (caller_appid >= MIN_ISOLATED_PROCESS_UID) &
			(caller_appid <= MAX_ISOLATED_PROCESS_UID);
	bool has_owner = (owner_appid >= MIN_APP_PROCESS_UID) &
			 (owner_appid <= MAX_APP_PROCESS_UID);

	/*
	 * Resolve isolated callers to the host app so HMA-OSS rules still
	 * apply when the query comes from an isolated service. Done
	 * unconditionally and selected with a mask to keep the normal-caller
	 * timing identical (see B14 below).
	 */
	caller_appid = (isolated & has_owner) ? owner_appid : caller_appid;

	/*
	 * HMA-OSS resolves which app UIDs a caller must not see into pairs;
	 * with no policy loaded this fails open, so a sweep sees a normal
	 * system instead of every app UID returning ESRCH.
	 *
	 * Always perform the policy lookup, regardless of seccomp state,
	 * self-query or UID range, and mask the result at the end. Early
	 * returns based on the UID range made a query across the UID 10000 or
	 * 20000 boundary measurably faster than one inside it, which is a
	 * timing side channel revealing the UID-range gate (honeypot B14).
	 */
	bool hidden = fgp_policy_should_hide((unsigned int)caller_appid,
					     (unsigned int)target_appid);
	bool eligible = is_seccomp_enabled() &
			(caller_uid != target_uid) &
			(caller_appid >= MIN_APP_PROCESS_UID) &
			(caller_appid <= MAX_APP_PROCESS_UID) &
			(target_appid >= MIN_APP_PROCESS_UID) &
			(target_appid <= MAX_APP_PROCESS_UID);

	return eligible & hidden;
}
