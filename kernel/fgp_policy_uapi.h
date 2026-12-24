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

/* Reply payload for FGP_CMD_GET_STATE; generation increments on every commit. */
struct fgp_state {
	unsigned long long generation;
	unsigned int count;
	unsigned int reserved;
};

/*
 * FGP_CMD_SET_NAMES blob: a sequence of records
 *   struct fgp_name_rec { u32 appid; u16 name_len; u16 reserved; char name[]; }
 * used to map an isolated process's package name back to its owner appId.
 * A zero-length blob clears the table.
 */
struct fgp_name_rec {
	unsigned int appid;
	unsigned short name_len;
	unsigned short reserved;
};

#endif /* __FGP_POLICY_UAPI_H */
