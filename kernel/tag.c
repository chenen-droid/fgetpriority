// SPDX-License-Identifier: GPL-2.0-only
/*
 * Per-task birth identity for fgetpriority.
 *
 * App ids are recorded once at credential birth in otherwise unused high
 * bits of thread_info.flags (bits 40..53 hold app_index + 1, bit 55 marks an
 * isolated child waiting for its owner app).  The tag is inherited across
 * fork, so descendants keep the identity of the app that created them even
 * after their UID becomes an isolated uid.
 *
 * All task_struct / thread_info / cred and thread list accesses go through
 * the runtime ABI offsets in abi.c.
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
	return fgp_task_flags_read(t);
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
	unsigned long *p = fgp_task_flags_ptr(t);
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
	unsigned long *p = fgp_task_flags_ptr(t);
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
	struct list_head *head;
	struct task_struct *thread;

	fgp_ti_set_tag_one(t, tag, overwrite);
	head = fgp_signal_thread_head(t);
	if (!head)
		return;
	rcu_read_lock();
	for (thread = fgp_thread_first(head); thread;
	     thread = fgp_thread_next(thread, head)) {
		if (thread != t)
			fgp_ti_set_tag_one(thread, tag, overwrite);
	}
	rcu_read_unlock();
}

static bool fgp_ti_mark_pending_group(struct task_struct *t, bool overwrite)
{
	struct list_head *head;
	struct task_struct *thread;
	bool marked = fgp_ti_mark_pending_one(t, overwrite);

	head = fgp_signal_thread_head(t);
	if (!head)
		return marked;
	rcu_read_lock();
	for (thread = fgp_thread_first(head); thread;
	     thread = fgp_thread_next(thread, head)) {
		if (thread != t && fgp_ti_mark_pending_one(thread, overwrite))
			marked = true;
	}
	rcu_read_unlock();
	return marked;
}

static bool fgp_ti_name_one(struct task_struct *t, unsigned int tag)
{
	unsigned long *p = fgp_task_flags_ptr(t);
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
	return fgp_ti_tag(fgp_current());
}

bool fgp_tag_is_pending(void)
{
	return fgp_ti_pending(fgp_current());
}

void fgp_tag_name_pending(unsigned int appid)
{
	struct task_struct *cur;
	struct list_head *head;
	struct task_struct *thread;
	unsigned int tag;

	if (appid < FGP_APP_MIN || appid >= FGP_APP_MIN + FGP_APP_SPAN)
		return;
	tag = appid - FGP_APP_MIN + 1u;

	cur = fgp_current();
	fgp_ti_name_one(cur, tag);
	head = fgp_signal_thread_head(cur);
	if (!head)
		return;
	rcu_read_lock();
	for (thread = fgp_thread_first(head); thread;
	     thread = fgp_thread_next(thread, head)) {
		if (thread != cur)
			fgp_ti_name_one(thread, tag);
	}
	rcu_read_unlock();
}

void fgp_tag_after_commit(unsigned int old_uid, unsigned int new_uid)
{
	struct task_struct *cur;
	unsigned int old_off = old_uid % 100000u;
	unsigned int new_off = new_uid % 100000u;
	unsigned int tag_now;

	if (!fgp_tag_active())
		return;
	cur = fgp_current();

	if (new_off >= FGP_ISOLATED_START && new_off <= FGP_ISOLATED_END) {
		/*
		 * A direct zygote/root drop into an isolated UID has no
		 * owner information yet; mark it pending so the first
		 * getpriority() call can resolve the package name.  A child
		 * forked from a tagged parent (app_zygote) keeps its
		 * inherited tag and is not marked pending.
		 */
		if (old_off < FGP_APP_MIN)
			fgp_ti_mark_pending_group(cur, old_uid == 0u);
		return;
	}

	if (new_off >= FGP_APP_MIN && new_off < FGP_DOMAIN_END) {
		unsigned int app;

		if (old_off >= FGP_APP_MIN)
			return;
		tag_now = fgp_ti_tag(cur);
		if (tag_now && old_uid != 0u)
			return;
		app = new_off % FGP_APP_SPAN;
		fgp_ti_set_tag_group(cur, app + 1u, true);
		return;
	}

	/*
	 * Dropping to a non-app identity (e.g. fsuid back to 0) must not leave
	 * an inherited birth tag behind.
	 */
	fgp_ti_set_tag_group(cur, 0, true);
}

#define FGP_TAG_PRIME_MAX_NODES	1000000u

void fgp_tag_prime(void)
{
	struct task_struct *task;
	unsigned int primed = 0;
	unsigned int nodes = 0;
	bool truncated = false;

	if (!fgp_tag_active())
		return;

	rcu_read_lock();
	task = &init_task;
	for (;;) {
		struct list_head *head;
		struct task_struct *thread;

		task = fgp_next_task(task);
		if (!task || task == &init_task)
			break;
		if (!fgp_abi_kptr((unsigned long)task) ||
		    nodes >= FGP_TAG_PRIME_MAX_NODES) {
			truncated = true;
			break;
		}
		nodes++;
		head = fgp_signal_thread_head(task);
		if (!head)
			continue;
		if (!fgp_abi_kptr((unsigned long)head)) {
			truncated = true;
			break;
		}
		for (thread = fgp_thread_first(head); thread;
		     thread = fgp_thread_next(thread, head)) {
			const struct cred *cred;
			unsigned int off;

			if (!fgp_abi_kptr((unsigned long)thread) ||
			    nodes >= FGP_TAG_PRIME_MAX_NODES) {
				truncated = true;
				break;
			}
			nodes++;
			cred = fgp_task_cred(thread);
			if (!cred)
				continue;
			off = fgp_cred_fsuid_val(cred) % 100000u;
			if (off >= FGP_APP_MIN && off < FGP_DOMAIN_END &&
			    fgp_ti_tag(thread) == 0) {
				unsigned int app = off % FGP_APP_SPAN;

				if (fgp_ti_set_tag_one(thread, app + 1u, false))
					primed++;
			}
		}
		if (truncated)
			break;
	}
	rcu_read_unlock();
	if (truncated)
		pr_warn("tag: task list traversal truncated at %u node(s)\n",
			nodes);
	pr_debug("fgetpriority: primed %u task(s) with birth tags\n",
		 primed);
}
