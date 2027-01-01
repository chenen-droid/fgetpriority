// SPDX-License-Identifier: GPL-2.0-only
/*
 * Per-task birth identity for fgetpriority.
 *
 * App ids are recorded once at credential birth in otherwise unused high
 * bits of thread_info.flags (bits 40..53 hold app_index + 1, bit 55 marks an
 * isolated child waiting for its owner app).  The tag is inherited across
 * fork, so descendants keep the identity of the app that created them even
 * after their UID becomes an isolated uid.
 */
#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/thread_info.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0)
#include <linux/sched/signal.h>
#endif

#define FGP_TAG_SHIFT		40
#define FGP_TAG_MASK		0x3fffUL
#define FGP_TAG_PENDING		(1UL << 55)
#define FGP_TAG_BITS		(FGP_TAG_MASK << FGP_TAG_SHIFT)
#define FGP_TAG_CLEAR		(FGP_TAG_BITS | FGP_TAG_PENDING)
#define FGP_TAG_SET(v)		(((unsigned long)(v)) << FGP_TAG_SHIFT)

#define FGP_APP_MIN		10000u
#define FGP_APP_SPAN		10000u
#define FGP_DOMAIN_END		40000u
#define FGP_ISOLATED_START	90000u
#define FGP_ISOLATED_END	99999u

static bool fgp_tag_tracking_active;

void fgp_tag_enable(bool on)
{
	WRITE_ONCE(fgp_tag_tracking_active, on);
}

bool fgp_tag_active(void)
{
	return READ_ONCE(fgp_tag_tracking_active);
}

static unsigned long fgp_ti_flags(struct task_struct *t)
{
	return READ_ONCE(task_thread_info(t)->flags);
}

static unsigned int fgp_ti_tag(struct task_struct *t)
{
	return (unsigned int)((fgp_ti_flags(t) >> FGP_TAG_SHIFT) &
			      FGP_TAG_MASK);
}

static bool fgp_ti_pending(struct task_struct *t)
{
	return (fgp_ti_flags(t) & FGP_TAG_PENDING) != 0;
}

static bool fgp_ti_set_tag_one(struct task_struct *t, unsigned int tag,
			       bool overwrite)
{
	unsigned long *p = &task_thread_info(t)->flags;
	unsigned long old, next;

	do {
		old = READ_ONCE(*p);
		if (!overwrite && (old & FGP_TAG_BITS))
			return false;
		next = (old & ~FGP_TAG_CLEAR) | FGP_TAG_SET(tag);
		if (next == old)
			return true;
	} while (cmpxchg(p, old, next) != old);
	return true;
}

static bool fgp_ti_mark_pending_one(struct task_struct *t, bool overwrite)
{
	unsigned long *p = &task_thread_info(t)->flags;
	unsigned long old, next;

	do {
		old = READ_ONCE(*p);
		if (!overwrite && (old & FGP_TAG_BITS))
			return false;
		next = (old & ~FGP_TAG_CLEAR) | FGP_TAG_PENDING;
		if (next == old)
			return true;
	} while (cmpxchg(p, old, next) != old);
	return true;
}

static void fgp_ti_set_tag_group(struct task_struct *t, unsigned int tag,
				 bool overwrite)
{
	struct task_struct *thread;

	fgp_ti_set_tag_one(t, tag, overwrite);
	rcu_read_lock();
	for_each_thread(t, thread) {
		if (thread != t)
			fgp_ti_set_tag_one(thread, tag, overwrite);
	}
	rcu_read_unlock();
}

static bool fgp_ti_mark_pending_group(struct task_struct *t, bool overwrite)
{
	struct task_struct *thread;
	bool marked = fgp_ti_mark_pending_one(t, overwrite);

	rcu_read_lock();
	for_each_thread(t, thread) {
		if (thread != t && fgp_ti_mark_pending_one(thread, overwrite))
			marked = true;
	}
	rcu_read_unlock();
	return marked;
}

static bool fgp_ti_name_one(struct task_struct *t, unsigned int tag)
{
	unsigned long *p = &task_thread_info(t)->flags;
	unsigned long old, next;

	do {
		old = READ_ONCE(*p);
		if (!(old & FGP_TAG_PENDING) && (old & FGP_TAG_BITS))
			return false;
		next = (old & ~FGP_TAG_CLEAR) | FGP_TAG_SET(tag);
		if (next == old)
			return true;
	} while (cmpxchg(p, old, next) != old);
	return true;
}

unsigned int fgp_tag_current(void)
{
	return fgp_ti_tag(current);
}

bool fgp_tag_is_pending(void)
{
	return fgp_ti_pending(current);
}

void fgp_tag_name_pending(unsigned int appid)
{
	struct task_struct *thread;
	unsigned int tag;

	if (appid < FGP_APP_MIN || appid >= FGP_APP_MIN + FGP_APP_SPAN)
		return;
	tag = appid - FGP_APP_MIN + 1u;

	fgp_ti_name_one(current, tag);
	rcu_read_lock();
	for_each_thread(current, thread) {
		if (thread != current)
			fgp_ti_name_one(thread, tag);
	}
	rcu_read_unlock();
}

void fgp_tag_after_commit(unsigned int old_uid, unsigned int new_uid)
{
	unsigned int old_off = old_uid % 100000u;
	unsigned int new_off = new_uid % 100000u;
	unsigned int tag_now;

	if (!fgp_tag_active())
		return;

	if (new_off >= FGP_ISOLATED_START && new_off <= FGP_ISOLATED_END) {
		/*
		 * A direct zygote/root drop into an isolated UID has no
		 * owner information yet; mark it pending so the first
		 * getpriority() call can resolve the package name.  A child
		 * forked from a tagged parent (app_zygote) keeps its
		 * inherited tag and is not marked pending.
		 */
		if (old_off < FGP_APP_MIN)
			fgp_ti_mark_pending_group(current, old_uid == 0u);
		return;
	}

	if (new_off >= FGP_APP_MIN && new_off < FGP_DOMAIN_END) {
		unsigned int app;

		if (old_off >= FGP_APP_MIN)
			return;
		tag_now = fgp_ti_tag(current);
		if (tag_now && old_uid != 0u)
			return;
		app = new_off % FGP_APP_SPAN;
		fgp_ti_set_tag_group(current, app + 1u, true);
		return;
	}

	/*
	 * Dropping to a non-app identity (e.g. fsuid back to 0) must not leave
	 * an inherited birth tag behind.
	 */
	fgp_ti_set_tag_group(current, 0, true);
}

void fgp_tag_prime(void)
{
	struct task_struct *task;
	unsigned int primed = 0;

	if (!fgp_tag_active())
		return;

	rcu_read_lock();
	for_each_process(task) {
		struct task_struct *thread;

		for_each_thread(task, thread) {
			const struct cred *cred = __task_cred(thread);
			unsigned int off;

			if (!cred)
				continue;
			off = (unsigned int)__kuid_val(cred->fsuid) % 100000u;
			if (off >= FGP_APP_MIN && off < FGP_DOMAIN_END &&
			    fgp_ti_tag(thread) == 0) {
				unsigned int app = off % FGP_APP_SPAN;

				if (fgp_ti_set_tag_one(thread, app + 1u, false))
					primed++;
			}
		}
	}
	rcu_read_unlock();
	pr_debug("fgetpriority: primed %u task(s) with birth tags\n",
		 primed);
}
