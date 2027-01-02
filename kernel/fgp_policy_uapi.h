/* SPDX-License-Identifier: GPL-2.0-only */
/* Modified by chenen-droid, 2026 (fgetpriority-next fork). */
/*
 * Shared wire format between fgetpriority's kernel policy table and the
 * userspace sync tool. Keep this header free of kernel-only types.
 */
#ifndef __FGP_POLICY_UAPI_H
#define __FGP_POLICY_UAPI_H

#define FGP_GENL_FAMILY_NAME "fgp"
#define FGP_GENL_VERSION 1

enum {
	FGP_ATTR_UNSPEC,
	FGP_ATTR_BLOB,
	FGP_ATTR_STATE,
	FGP_ATTR_LAYOUT,
	FGP_ATTR_ABI,
	__FGP_ATTR_MAX,
};
#define FGP_ATTR_MAX (__FGP_ATTR_MAX - 1)

enum {
	FGP_CMD_UNSPEC,
	FGP_CMD_RESET,
	FGP_CMD_CHUNK,
	FGP_CMD_COMMIT,
	FGP_CMD_GET_STATE,
	FGP_CMD_SET_NAMES,
	FGP_CMD_SET_LAYOUT,
	FGP_CMD_SET_ABI,
	__FGP_CMD_MAX,
};
#define FGP_CMD_MAX (__FGP_CMD_MAX - 1)

#define FGP_APP_UID_MIN 10000u
#define FGP_APP_UID_MAX 19999u

#define FGP_POLICY_MAX_PAIRS 262144u
#define FGP_POLICY_MAX_BYTES (FGP_POLICY_MAX_PAIRS * 8u)
#define FGP_NAMES_MAX_BYTES 32768u
#define FGP_NAME_MAX_LEN 255u

/* Start a staged policy upload; bytes must be a multiple of 8. */
struct fgp_reset {
	unsigned int bytes;
};

/* Chunk header followed by len bytes of pair data. */
struct fgp_chunk_hdr {
	unsigned int offset;
	unsigned int len;
};

/*
 * Reply payload for FGP_CMD_GET_STATE; generation increments on every commit.
 * Newer kernels append version_code/state_version; older userspace only reads
 * the first 16 bytes, and newer userspace treats a 16-byte reply as a legacy
 * kernel module that cannot report its version.
 */
#define FGP_STATE_VERSION	2u

struct fgp_state {
	unsigned long long generation;
	unsigned int count;
	unsigned int reserved;
	unsigned int version_code;  /* module.prop versionCode at build time; 0 unknown */
	unsigned int state_version; /* FGP_STATE_VERSION */
};

#ifndef FGP_MODULE_VERSION_CODE
#define FGP_MODULE_VERSION_CODE 0u
#endif

/*
 * fgp_state.reserved flags for the zero-width path guard.  Older kernels
 * leave reserved == 0, which reads as "unknown" on newer userspace.
 * FGP_ZWC_LAYOUT_READY means a struct layout is available (from BTF, or the
 * natural layout fallback on non-RANDSTRUCT kernels) and the dentry snapshot
 * helpers are available, i.e. relative base-path checks are active.
 */
#define FGP_ZWC_LAYOUT_READY	0x1u
#define FGP_ZWC_MODE_SHIFT	1u
#define FGP_ZWC_MODE_MASK	(0x3u << FGP_ZWC_MODE_SHIFT)
#define FGP_ZWC_MODE_UNKNOWN	0u
#define FGP_ZWC_MODE_OFF	1u
#define FGP_ZWC_MODE_RAW	2u
#define FGP_ZWC_MODE_KPROBE	3u

/*
 * fgp_state.reserved flags for the runtime kernel ABI adaptation.  A kernel
 * that understands these bits always sets FGP_STATE_ABI_AWARE, so userspace
 * can tell an old kernel (no flags) from a new one that has not armed its
 * hooks yet.  FGP_STATE_ABI_REQUIRED means the compile-time task layout did
 * not match the running kernel and userspace must upload FGP_CMD_SET_ABI
 * before hooks can be armed.
 */
#define FGP_STATE_ABI_AWARE	(1u << 3)
#define FGP_STATE_ABI_REQUIRED	(1u << 4)
#define FGP_STATE_ABI_READY	(1u << 5)
#define FGP_STATE_HOOKS_ARMED	(1u << 6)

/*
 * FGP_CMD_SET_NAMES blob: a sequence of records
 *   struct fgp_name_rec { u32 appid; u16 name_len; u16 flags; char name[]; }
 * used to map an isolated process's package name back to its owner appId and
 * to classify hidden package targets for the parent-directory metadata guard.
 * A zero-length blob clears the table.
 */
struct fgp_name_rec {
	unsigned int appid;
	unsigned short name_len;
	unsigned short flags;
};

/* fgp_name_rec.flags: package owns a directory under /data/app or /data/user/0 */
#define FGP_NAME_FLAG_APP_DIR	(1u << 0)
#define FGP_NAME_FLAG_DATA_DIR	(1u << 1)

/*
 * FGP_CMD_SET_LAYOUT payload: byte offsets of the private struct fields the
 * zero-width path guard reads.  They are resolved from /sys/kernel/btf/vmlinux
 * by userspace because struct nameidata and struct dentry may be randomized.
 * Offsets are absolute byte offsets from the start of the structure.
 *
 * Version 1 is 16 bytes (FGP_LAYOUT_V1_BYTES).  Version 2 appends
 * nameidata_path_off (20 bytes); kernels accept both lengths, and version 2
 * requires the full 20-byte payload.  Newer userspace falls back to a 16-byte
 * version 1 payload when the kernel rejects the extended layout.
 */
#define FGP_LAYOUT_VERSION 2u
#define FGP_LAYOUT_V1_BYTES 16u

struct fgp_layout {
	unsigned int version;
	unsigned int nameidata_dentry_off; /* nd->path.dentry */
	unsigned int nameidata_flags_off;  /* nd->flags */
	unsigned int dentry_parent_off;    /* dentry->d_parent */
	unsigned int nameidata_path_off;   /* nd->path (version 2+) */
};

/*
 * FGP_CMD_SET_ABI payload: runtime offsets of the task/cred/mm/signal fields
 * the hooks read.  The compile-time offsets come from the DDK headers of a
 * KMI, but vendor kernels of the same KMI can have a different layout (and
 * 6.18 moved 'current' to TPIDRRO_EL0 after 6.18.32).  Userspace resolves
 * these from /sys/kernel/btf/vmlinux and sends them together with its own
 * pid/uid; the kernel picks the register that yields a task_struct matching
 * that pid/uid and validates every offset before arming any hook.
 *
 * All offsets are byte offsets.  The *_size fields are sizeof() of the
 * corresponding structure so the kernel can reject out-of-bounds offsets.
 */
#define FGP_ABI_VERSION 1u

struct fgp_abi {
	unsigned int version;
	unsigned int task_cred_off;        /* task_struct.cred */
	unsigned int cred_uid_off;         /* cred.uid */
	unsigned int cred_fsuid_off;       /* cred.fsuid */
	unsigned int task_real_parent_off; /* task_struct.real_parent */
	unsigned int task_mm_off;          /* task_struct.mm */
	unsigned int mm_arg_start_off;     /* mm_struct.arg_start */
	unsigned int mm_arg_end_off;       /* mm_struct.arg_end */
	unsigned int task_tasks_off;       /* task_struct.tasks */
	unsigned int task_thread_node_off; /* task_struct.thread_node */
	unsigned int task_signal_off;      /* task_struct.signal */
	unsigned int signal_thread_head_off; /* signal_struct.thread_head */
	unsigned int task_flags_off;       /* task_struct.thread_info.flags */
	unsigned int task_pid_off;         /* task_struct.pid */
	unsigned int task_tgid_off;        /* task_struct.tgid */
	unsigned int task_comm_off;        /* task_struct.comm */
	unsigned int task_size;            /* sizeof(struct task_struct) */
	unsigned int cred_size;            /* sizeof(struct cred) */
	unsigned int mm_size;              /* sizeof(struct mm_struct) */
	unsigned int signal_size;          /* sizeof(struct signal_struct) */
	unsigned int sender_pid;           /* sender task group id (tgid) */
	unsigned int sender_uid;           /* sender real uid */
};

_Static_assert(sizeof(struct fgp_abi) == 22 * 4,
	       "struct fgp_abi wire layout must stay 88 bytes");

#endif /* __FGP_POLICY_UAPI_H */
