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
	if (unlikely(uid >= AID_USER_OFFSET))
		uid %= AID_USER_OFFSET;
	return uid;
}

static __always_inline bool getpriority_should_swap(int who)
{
	if (unlikely(!is_seccomp_enabled()))
		return false;

	/*
	 * kuid_t is already a global kernel UID; Android multi-user UIDs are
	 * userId * AID_USER_OFFSET + appId. Compare the full UID for self
	 * first, then classify by appId so secondary-user system/isolated UIDs
	 * are not mistaken for package UIDs.
	 */
	int caller_uid = current_uid().val;
	int target_uid = who;
	if (likely(caller_uid == target_uid))
		return false;

	int caller_appid = getpriority_appid(caller_uid);
	int target_appid = getpriority_appid(target_uid);

	// only filter appuid calls; isolated/system/special ranges stay visible
	if (unlikely(caller_appid < MIN_APP_PROCESS_UID ||
		     caller_appid > MAX_APP_PROCESS_UID))
		return false;

	/*
	 * Isolated-process UIDs (90000-99999) and other special ranges are
	 * not package UIDs, so hiding them protects nothing and only breaks
	 * processes probing their own isolated services. It also fingerprints
	 * the module through priority-syscall consistency checks.
	 */
	if (unlikely(target_appid < MIN_APP_PROCESS_UID ||
		     target_appid > MAX_APP_PROCESS_UID))
		return false;

	return true;
}
