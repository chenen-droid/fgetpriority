// SPDX-License-Identifier: GPL-2.0-only
/* Modified by chenen-droid, 2026 (fgetpriority-next fork). */
/*
 * Runtime kernel ABI adaptation.
 *
 * The kernel module is compiled against DDK headers for a KMI, but the
 * running vendor kernel can have a different task_struct layout and, since
 * 6.18, can store `current` in either SP_EL0 (<= 6.18.32 / GKI 6.18.32) or
 * TPIDRRO_EL0 (>= 6.18.33).  Using compile-time offsets or the wrong register
 * on such a kernel crashes in the hooks (and a half-finished init leaves the
 * raw branch patches behind, turning one Oops into an Oops storm).
 *
 * Everything that dereferences current/task_struct goes through the
 * accessors below.  Offsets come from either:
 *   - the compile-time layout, only if it validates against the running
 *     kernel's own init_task / current task at init time; or
 *   - FGP_CMD_SET_ABI from userspace (parsed from /sys/kernel/btf/vmlinux),
 *     validated here against the sending process's own task_struct.
 * Hooks stay unarmed (forwarding to the native functions) until one of the
 * two paths has validated both the current register and every offset.
 */
#ifndef FGP_ABI_C
#define FGP_ABI_C

#include <linux/cred.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/seccomp.h>
#include <linux/thread_info.h>
#include <linux/types.h>

#include "fgp_policy_uapi.h"

enum fgp_current_abi {
	FGP_CUR_UNSET = 0,
	FGP_CUR_SP_EL0 = 1,
	FGP_CUR_TPIDRRO_EL0 = 2,
};

struct fgp_abi_spec {
	unsigned int task_cred_off;
	unsigned int cred_uid_off;
	unsigned int cred_fsuid_off;
	unsigned int task_real_parent_off;
	unsigned int task_mm_off;
	unsigned int mm_arg_start_off;
	unsigned int mm_arg_end_off;
	unsigned int task_tasks_off;
	unsigned int task_thread_node_off;
	unsigned int task_signal_off;
	unsigned int signal_thread_head_off;
	unsigned int task_flags_off;
	unsigned int task_seccomp_mode_off;
	unsigned int task_pid_off;
	unsigned int task_tgid_off;
	unsigned int task_comm_off;
	unsigned int task_size;
	unsigned int cred_size;
	unsigned int mm_size;
	unsigned int signal_size;
};

/* Published once before fgp_hooks_armed becomes true; read-only afterwards. */
static struct fgp_abi_spec fgp_abi;
static unsigned int fgp_current_abi;
static bool fgp_abi_ready;
static bool fgp_abi_required;
static bool fgp_hooks_armed;
static DEFINE_MUTEX(fgp_arm_lock);

/* Defined after all hook implementations in main.c. */
static int fgp_apply_user_abi(const struct fgp_abi *wire);

static const char *fgp_abi_current_name(unsigned int abi)
{
	switch (abi) {
	case FGP_CUR_SP_EL0:
		return "SP_EL0";
	case FGP_CUR_TPIDRRO_EL0:
		return "TPIDRRO_EL0";
	default:
		return "unset";
	}
}

static bool fgp_abi_kptr(unsigned long v)
{
	return (v >> 52) == 0xfffUL && (v & 7u) == 0;
}

static bool fgp_abi_read(unsigned long base, unsigned int off, void *dst,
			 size_t len)
{
	uintptr_t addr;

	if (!base || off > 0x10000u)
		return false;
	addr = base + off;
	if (addr < base)
		return false;
	return copy_from_kernel_nofault(dst, (const void *)addr, len) == 0;
}

static bool fgp_abi_ptr_field(unsigned int off, unsigned int size)
{
	return !(off & 7u) && size >= 8u && off <= size - 8u;
}

static bool fgp_abi_list_field(unsigned int off, unsigned int size)
{
	return !(off & 7u) && size >= 16u && off <= size - 16u;
}

static bool fgp_abi_u32_field(unsigned int off, unsigned int size)
{
	return !(off & 3u) && size >= 4u && off <= size - 4u;
}

static bool fgp_abi_u64_field(unsigned int off, unsigned int size)
{
	return fgp_abi_ptr_field(off, size);
}

static bool fgp_abi_spec_ok(const struct fgp_abi_spec *s)
{
	if (s->task_size < 64u || s->task_size > 65536u)
		return false;
	if (s->cred_size < 16u || s->cred_size > 4096u)
		return false;
	if (s->mm_size < 64u || s->mm_size > 8192u)
		return false;
	if (s->signal_size < 64u || s->signal_size > 8192u)
		return false;

	if (!fgp_abi_ptr_field(s->task_cred_off, s->task_size) ||
	    !fgp_abi_ptr_field(s->task_real_parent_off, s->task_size) ||
	    !fgp_abi_ptr_field(s->task_mm_off, s->task_size) ||
	    !fgp_abi_list_field(s->task_tasks_off, s->task_size) ||
	    !fgp_abi_list_field(s->task_thread_node_off, s->task_size) ||
	    !fgp_abi_ptr_field(s->task_signal_off, s->task_size) ||
	    !fgp_abi_u64_field(s->task_flags_off, s->task_size) ||
	    !fgp_abi_u32_field(s->task_seccomp_mode_off, s->task_size) ||
	    !fgp_abi_u32_field(s->task_pid_off, s->task_size) ||
	    !fgp_abi_u32_field(s->task_tgid_off, s->task_size))
		return false;
	if (s->task_comm_off >= s->task_size ||
	    s->task_size - s->task_comm_off < 16u)
		return false;

	if (!fgp_abi_u32_field(s->cred_uid_off, s->cred_size) ||
	    !fgp_abi_u32_field(s->cred_fsuid_off, s->cred_size))
		return false;
	if (!fgp_abi_u64_field(s->mm_arg_start_off, s->mm_size) ||
	    !fgp_abi_u64_field(s->mm_arg_end_off, s->mm_size))
		return false;
	if (!fgp_abi_list_field(s->signal_thread_head_off, s->signal_size))
		return false;
	return true;
}

static bool fgp_abi_comm_ok(const char comm[16])
{
	unsigned int i;
	bool any = false;

	for (i = 0; i < 16u; i++) {
		unsigned char c = (unsigned char)comm[i];

		if (!c)
			return any;
		if (c < 0x20 || c > 0x7e)
			return false;
		any = true;
	}
	return false;
}

/*
 * Validate one candidate task_struct pointer (read from SP_EL0 or
 * TPIDRRO_EL0) using the given offsets.  Every read goes through
 * copy_from_kernel_nofault, so wrong offsets can only fail the check, never
 * fault the kernel.  The checks cover the process/thread list links, pid,
 * comm, cred uid/fsuid, real_parent, mm args, signal thread list, seccomp
 * mode and thread_info flags.
 */
static bool fgp_abi_check_task(const struct fgp_abi_spec *s,
			       unsigned long cand, bool require_sender,
			       unsigned int sender_pid, unsigned int sender_uid)
{
	u32 pid = 0, tgid = 0, uid = 0, fsuid = 0, seccomp_mode = 0;
	u64 next = 0, prev = 0, back = 0;
	u64 cred = 0, real_parent = 0, mm = 0, signal = 0;
	u64 node_next = 0, node_prev = 0, tasks_node, thread_node;
	u64 sig_next = 0, sig_prev = 0, head_addr;
	u64 arg_start = 0, arg_end = 0, flags = 0;
	u32 parent_pid = 0;
	char comm[16];
	unsigned int expect_uid = require_sender ? sender_uid : 0u;

	if (!fgp_abi_kptr(cand))
		return false;

	/* task_struct.tasks must be a consistent doubly-linked list node. */
	if (!fgp_abi_read(cand, s->task_tasks_off, &next, sizeof(next)) ||
	    !fgp_abi_read(cand, s->task_tasks_off + 8u, &prev, sizeof(prev)))
		return false;
	if (!fgp_abi_kptr(next) || !fgp_abi_kptr(prev))
		return false;
	tasks_node = cand + s->task_tasks_off;
	if (!fgp_abi_read(next, 8u, &back, sizeof(back)) ||
	    back != tasks_node)
		return false;
	if (!fgp_abi_read(prev, 0u, &back, sizeof(back)) ||
	    back != tasks_node)
		return false;

	if (!fgp_abi_read(cand, s->task_pid_off, &pid, sizeof(pid)) ||
	    !fgp_abi_read(cand, s->task_tgid_off, &tgid, sizeof(tgid)))
		return false;
	if (pid == 0 || pid >= 0x400000u || tgid == 0 || tgid >= 0x400000u)
		return false;
	if (require_sender && pid != sender_pid && tgid != sender_pid)
		return false;

	if (!fgp_abi_read(cand, s->task_comm_off, comm, sizeof(comm)) ||
	    !fgp_abi_comm_ok(comm))
		return false;

	if (!fgp_abi_read(cand, s->task_cred_off, &cred, sizeof(cred)) ||
	    !fgp_abi_kptr(cred))
		return false;
	if (!fgp_abi_read(cred, s->cred_uid_off, &uid, sizeof(uid)) ||
	    !fgp_abi_read(cred, s->cred_fsuid_off, &fsuid, sizeof(fsuid)))
		return false;
	if (uid != expect_uid || fsuid != expect_uid)
		return false;

	if (!fgp_abi_read(cand, s->task_real_parent_off, &real_parent,
			  sizeof(real_parent)) ||
	    !fgp_abi_kptr(real_parent) ||
	    !fgp_abi_read(real_parent, s->task_pid_off, &parent_pid,
			  sizeof(pid)) ||
	    parent_pid >= 0x400000u)
		return false;

	if (!fgp_abi_read(cand, s->task_mm_off, &mm, sizeof(mm)) ||
	    !fgp_abi_kptr(mm))
		return false;
	if (!fgp_abi_read(mm, s->mm_arg_start_off, &arg_start,
			  sizeof(arg_start)) ||
	    !fgp_abi_read(mm, s->mm_arg_end_off, &arg_end,
			  sizeof(arg_end)))
		return false;
	if (arg_start > arg_end || arg_end - arg_start > 0x400000u ||
	    arg_start >= (1UL << 52) || arg_end >= (1UL << 52))
		return false;

	if (!fgp_abi_read(cand, s->task_signal_off, &signal,
			  sizeof(signal)) ||
	    !fgp_abi_kptr(signal))
		return false;
	head_addr = signal + s->signal_thread_head_off;
	if (!fgp_abi_read(head_addr, 0u, &sig_next, sizeof(sig_next)) ||
	    !fgp_abi_read(head_addr, 8u, &sig_prev, sizeof(sig_prev)) ||
	    !fgp_abi_kptr(sig_next) || !fgp_abi_kptr(sig_prev))
		return false;
	if (!fgp_abi_read(sig_next, 8u, &back, sizeof(back)) ||
	    back != head_addr)
		return false;
	if (!fgp_abi_read(sig_prev, 0u, &back, sizeof(back)) ||
	    back != head_addr)
		return false;

	if (!fgp_abi_read(cand, s->task_thread_node_off, &node_next,
			  sizeof(node_next)) ||
	    !fgp_abi_read(cand, s->task_thread_node_off + 8u, &node_prev,
			  sizeof(node_prev)) ||
	    !fgp_abi_kptr(node_next) || !fgp_abi_kptr(node_prev))
		return false;
	thread_node = cand + s->task_thread_node_off;
	if (!fgp_abi_read(node_next, 8u, &back, sizeof(back)) ||
	    back != thread_node)
		return false;
	if (!fgp_abi_read(node_prev, 0u, &back, sizeof(back)) ||
	    back != thread_node)
		return false;

	if (!fgp_abi_read(cand, s->task_flags_off, &flags, sizeof(flags)))
		return false;
	(void)flags;
	if (!fgp_abi_read(cand, s->task_seccomp_mode_off, &seccomp_mode,
			  sizeof(seccomp_mode)) ||
	    seccomp_mode > 2u)
		return false;
	return true;
}

/* Read both ABI candidate registers and return the one that validates. */
static unsigned int fgp_abi_detect_current(const struct fgp_abi_spec *s,
					   bool require_sender,
					   unsigned int sender_pid,
					   unsigned int sender_uid)
{
	unsigned long sp_el0;
	unsigned long tp_el0;
	bool sp_ok;
	bool tp_ok;

	asm volatile("mrs %0, sp_el0" : "=r"(sp_el0));
	asm volatile("mrs %0, tpidrro_el0" : "=r"(tp_el0));
	sp_ok = fgp_abi_check_task(s, sp_el0, require_sender, sender_pid,
				   sender_uid);
	tp_ok = fgp_abi_check_task(s, tp_el0, require_sender, sender_pid,
				   sender_uid);
	if (sp_ok == tp_ok)
		return FGP_CUR_UNSET;
	return sp_ok ? FGP_CUR_SP_EL0 : FGP_CUR_TPIDRRO_EL0;
}

static void fgp_abi_store(const struct fgp_abi_spec *spec, unsigned int abi)
{
	fgp_abi = *spec;
	fgp_current_abi = abi;
	smp_wmb();
}

static inline unsigned long fgp_sysreg_sp_el0(void)
{
	unsigned long v;

	asm volatile("mrs %0, sp_el0" : "=r"(v));
	return v;
}

static inline unsigned long fgp_sysreg_tpidrro_el0(void)
{
	unsigned long v;

	asm volatile("mrs %0, tpidrro_el0" : "=r"(v));
	return v;
}

/* Runtime current: must be used instead of the current macro in this module. */
static __always_inline struct task_struct *fgp_current(void)
{
	unsigned long v;

	if (READ_ONCE(fgp_current_abi) == FGP_CUR_TPIDRRO_EL0)
		v = fgp_sysreg_tpidrro_el0();
	else
		v = fgp_sysreg_sp_el0();
	return (struct task_struct *)v;
}

static __always_inline void *fgp_task_field(const struct task_struct *t,
					    unsigned int off)
{
	return (char *)t + off;
}

static __always_inline const struct cred *
fgp_task_cred(const struct task_struct *t)
{
	return READ_ONCE(*(const struct cred *const *)fgp_task_field(
		t, fgp_abi.task_cred_off));
}

static __always_inline unsigned int fgp_cred_uid_val(const struct cred *c)
{
	return READ_ONCE(*(const unsigned int *)((const char *)c +
						 fgp_abi.cred_uid_off));
}

static __always_inline unsigned int fgp_cred_fsuid_val(const struct cred *c)
{
	return READ_ONCE(*(const unsigned int *)((const char *)c +
						 fgp_abi.cred_fsuid_off));
}

static __always_inline int fgp_task_uid_val(const struct task_struct *t)
{
	const struct cred *cred = fgp_task_cred(t);

	return cred ? (int)fgp_cred_uid_val(cred) : 0;
}

static __always_inline struct task_struct *
fgp_task_real_parent(const struct task_struct *t)
{
	return READ_ONCE(*(struct task_struct *const *)fgp_task_field(
		t, fgp_abi.task_real_parent_off));
}

static __always_inline struct mm_struct *
fgp_task_mm(const struct task_struct *t)
{
	return READ_ONCE(*(struct mm_struct *const *)fgp_task_field(
		t, fgp_abi.task_mm_off));
}

static __always_inline unsigned long
fgp_task_flags_read(const struct task_struct *t)
{
	return READ_ONCE(*(const unsigned long *)fgp_task_field(
		t, fgp_abi.task_flags_off));
}

static __always_inline unsigned long *
fgp_task_flags_ptr(struct task_struct *t)
{
	return (unsigned long *)fgp_task_field(t, fgp_abi.task_flags_off);
}

static __always_inline unsigned int
fgp_task_seccomp_mode(const struct task_struct *t)
{
	return READ_ONCE(*(const unsigned int *)fgp_task_field(
		t, fgp_abi.task_seccomp_mode_off));
}

static __always_inline struct signal_struct *
fgp_task_signal(const struct task_struct *t)
{
	return READ_ONCE(*(struct signal_struct *const *)fgp_task_field(
		t, fgp_abi.task_signal_off));
}

static __always_inline unsigned long fgp_mm_arg_start(const struct mm_struct *mm)
{
	return READ_ONCE(*(const unsigned long *)((const char *)mm +
						 fgp_abi.mm_arg_start_off));
}

static __always_inline unsigned long fgp_mm_arg_end(const struct mm_struct *mm)
{
	return READ_ONCE(*(const unsigned long *)((const char *)mm +
						 fgp_abi.mm_arg_end_off));
}

static __always_inline struct list_head *
fgp_task_tasks_node(const struct task_struct *t)
{
	return (struct list_head *)fgp_task_field(t, fgp_abi.task_tasks_off);
}

static __always_inline struct task_struct *
fgp_next_task(const struct task_struct *t)
{
	struct list_head *next = READ_ONCE(fgp_task_tasks_node(t)->next);

	return (struct task_struct *)((char *)next - fgp_abi.task_tasks_off);
}

static __always_inline struct list_head *
fgp_task_thread_node(const struct task_struct *t)
{
	return (struct list_head *)fgp_task_field(t,
						  fgp_abi.task_thread_node_off);
}

static __always_inline struct list_head *
fgp_signal_thread_head(const struct task_struct *t)
{
	struct signal_struct *sig = fgp_task_signal(t);

	return sig ? (struct list_head *)((char *)sig +
					  fgp_abi.signal_thread_head_off) :
		     NULL;
}

static __always_inline struct task_struct *
fgp_thread_entry(struct list_head *node)
{
	return (struct task_struct *)((char *)node -
				      fgp_abi.task_thread_node_off);
}

static __always_inline struct task_struct *
fgp_thread_first(struct list_head *head)
{
	struct list_head *node = READ_ONCE(head->next);

	return node == head ? NULL : fgp_thread_entry(node);
}

static __always_inline struct task_struct *
fgp_thread_next(const struct task_struct *t, struct list_head *head)
{
	struct list_head *node = READ_ONCE(fgp_task_thread_node(t)->next);

	return node == head ? NULL : fgp_thread_entry(node);
}

static __always_inline bool fgp_abi_is_waiting(void)
{
	return READ_ONCE(fgp_abi_required) && !READ_ONCE(fgp_hooks_armed);
}

static __always_inline bool fgp_abi_ready_now(void)
{
	return READ_ONCE(fgp_abi_ready) && !READ_ONCE(fgp_abi_required);
}

static unsigned int fgp_abi_state_flags(void)
{
	unsigned int flags = FGP_STATE_ABI_AWARE;

	if (READ_ONCE(fgp_abi_required) && !READ_ONCE(fgp_hooks_armed))
		flags |= FGP_STATE_ABI_REQUIRED;
	if (READ_ONCE(fgp_abi_ready))
		flags |= FGP_STATE_ABI_READY;
	if (READ_ONCE(fgp_hooks_armed))
		flags |= FGP_STATE_HOOKS_ARMED;
	return flags;
}

static const struct fgp_abi_spec fgp_compiled_abi_spec = {
	.task_cred_off = offsetof(struct task_struct, cred),
	.cred_uid_off = offsetof(struct cred, uid),
	.cred_fsuid_off = offsetof(struct cred, fsuid),
	.task_real_parent_off = offsetof(struct task_struct, real_parent),
	.task_mm_off = offsetof(struct task_struct, mm),
	.mm_arg_start_off = offsetof(struct mm_struct, arg_start),
	.mm_arg_end_off = offsetof(struct mm_struct, arg_end),
	.task_tasks_off = offsetof(struct task_struct, tasks),
	.task_thread_node_off = offsetof(struct task_struct, thread_node),
	.task_signal_off = offsetof(struct task_struct, signal),
	.signal_thread_head_off = offsetof(struct signal_struct, thread_head),
	.task_flags_off = offsetof(struct task_struct, thread_info) +
			  offsetof(struct thread_info, flags),
	.task_seccomp_mode_off = offsetof(struct task_struct, seccomp) +
				 offsetof(struct seccomp, mode),
	.task_pid_off = offsetof(struct task_struct, pid),
	.task_tgid_off = offsetof(struct task_struct, tgid),
	.task_comm_off = offsetof(struct task_struct, comm),
	.task_size = sizeof(struct task_struct),
	.cred_size = sizeof(struct cred),
	.mm_size = sizeof(struct mm_struct),
	.signal_size = sizeof(struct signal_struct),
};

#ifdef MODULE
static bool fgp_force_abi_wait;
module_param_named(force_abi_wait, fgp_force_abi_wait, bool, 0000);
MODULE_PARM_DESC(force_abi_wait,
		 "skip compile-time ABI self-test and wait for userspace SET_ABI");
#endif

/*
 * Called from module init before any hook is installed.  Returns true when
 * the compile-time layout and current register match the running kernel.
 * Otherwise the module waits unarmed for FGP_CMD_SET_ABI.
 */
static bool fgp_abi_init_selftest(void)
{
	unsigned int abi;

	WRITE_ONCE(fgp_abi_ready, false);
	WRITE_ONCE(fgp_abi_required, false);
	WRITE_ONCE(fgp_hooks_armed, false);
	WRITE_ONCE(fgp_current_abi, FGP_CUR_UNSET);

#ifdef MODULE
	if (READ_ONCE(fgp_force_abi_wait)) {
		WRITE_ONCE(fgp_abi_required, true);
		pr_info("init: ABI self-test disabled; waiting for userspace SET_ABI\n");
		return false;
	}
#endif
	if (!fgp_abi_spec_ok(&fgp_compiled_abi_spec)) {
		WRITE_ONCE(fgp_abi_required, true);
		pr_warn("init: compiled task layout invalid; waiting for userspace SET_ABI\n");
		return false;
	}
	abi = fgp_abi_detect_current(&fgp_compiled_abi_spec, false, 0, 0);
	if (abi == FGP_CUR_UNSET) {
		WRITE_ONCE(fgp_abi_required, true);
		pr_warn("init: compiled task layout does not match running kernel; waiting for userspace SET_ABI\n");
		return false;
	}
	fgp_abi_store(&fgp_compiled_abi_spec, abi);
	WRITE_ONCE(fgp_abi_ready, true);
	pr_info("init: compiled ABI layout matches kernel (current=%s)\n",
		fgp_abi_current_name(abi));
	return true;
}

/*
 * Validate an incoming FGP_CMD_SET_ABI payload using the sending task's own
 * task_struct.  On success the runtime offsets/register are stored; the
 * caller then arms the hooks.  Returns 0 on success, -EINVAL otherwise.
 */
static int fgp_abi_accept_user(const struct fgp_abi *wire)
{
	struct fgp_abi_spec spec;
	unsigned int abi;

	if (!wire || wire->version != FGP_ABI_VERSION)
		return -EINVAL;
	if (!wire->sender_pid || wire->sender_pid >= 0x400000u)
		return -EINVAL;

	memset(&spec, 0, sizeof(spec));
	spec.task_cred_off = wire->task_cred_off;
	spec.cred_uid_off = wire->cred_uid_off;
	spec.cred_fsuid_off = wire->cred_fsuid_off;
	spec.task_real_parent_off = wire->task_real_parent_off;
	spec.task_mm_off = wire->task_mm_off;
	spec.mm_arg_start_off = wire->mm_arg_start_off;
	spec.mm_arg_end_off = wire->mm_arg_end_off;
	spec.task_tasks_off = wire->task_tasks_off;
	spec.task_thread_node_off = wire->task_thread_node_off;
	spec.task_signal_off = wire->task_signal_off;
	spec.signal_thread_head_off = wire->signal_thread_head_off;
	spec.task_flags_off = wire->task_flags_off;
	spec.task_seccomp_mode_off = wire->task_seccomp_mode_off;
	spec.task_pid_off = wire->task_pid_off;
	spec.task_tgid_off = wire->task_tgid_off;
	spec.task_comm_off = wire->task_comm_off;
	spec.task_size = wire->task_size;
	spec.cred_size = wire->cred_size;
	spec.mm_size = wire->mm_size;
	spec.signal_size = wire->signal_size;

	if (!fgp_abi_spec_ok(&spec)) {
		pr_warn("abi: rejected out-of-range offsets\n");
		return -EINVAL;
	}
	abi = fgp_abi_detect_current(&spec, true, wire->sender_pid,
				     wire->sender_uid);
	if (abi == FGP_CUR_UNSET) {
		pr_warn("abi: rejected offsets for sender pid %u uid %u\n",
			wire->sender_pid, wire->sender_uid);
		return -EINVAL;
	}
	if (READ_ONCE(fgp_hooks_armed)) {
		/* Already armed with a validated layout; keep it. */
		return 0;
	}
	fgp_abi_store(&spec, abi);
	WRITE_ONCE(fgp_abi_ready, true);
	WRITE_ONCE(fgp_abi_required, false);
	smp_wmb();
	pr_info("abi: userspace layout validated (current=%s)\n",
		fgp_abi_current_name(abi));
	return 0;
}

#endif /* FGP_ABI_C */
