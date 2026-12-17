/* SPDX-License-Identifier: GPL-2.0-only */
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
	__FGP_CMD_MAX,
};
#define FGP_CMD_MAX (__FGP_CMD_MAX - 1)

#define FGP_APP_UID_MIN 10000u
#define FGP_APP_UID_MAX 19999u

#define FGP_POLICY_MAX_PAIRS 262144u
#define FGP_POLICY_MAX_BYTES (FGP_POLICY_MAX_PAIRS * 8u)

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

#endif /* __FGP_POLICY_UAPI_H */
