// SPDX-License-Identifier: GPL-2.0-only
/*
 * Parent directory metadata guard for /data/app, /data/user/0 and
 * /data/user_de/0.
 *
 * A hidden package still owns a directory under these parents, so the
 * directory metadata (st_nlink, st_size, st_blocks) reveals how many entries
 * were hidden from the caller (e.g. HMAL detection compares st_nlink - 2 with
 * the visible package list).  Wrap the getattr operation of those fixed
 * inodes only and subtract the caller's hidden package counts, scaled so the
 * values look like the directories of the hidden packages never existed.
 */
#include <linux/dcache.h>
#include <linux/fs.h>
#include <linux/math64.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/rcupdate.h>
#include <linux/stat.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
#define FGP_GETATTR_PARAMS \
	struct mnt_idmap *idmap, const struct path *path, \
	struct kstat *stat, u32 request_mask, unsigned int flags
#define FGP_GETATTR_ARGS idmap, path, stat, request_mask, flags
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
#define FGP_GETATTR_PARAMS \
	struct user_namespace *mnt_userns, const struct path *path, \
	struct kstat *stat, u32 request_mask, unsigned int flags
#define FGP_GETATTR_ARGS mnt_userns, path, stat, request_mask, flags
#else
#define FGP_GETATTR_PARAMS \
	const struct path *path, struct kstat *stat, \
	u32 request_mask, unsigned int flags
#define FGP_GETATTR_ARGS path, stat, request_mask, flags
#endif

typedef int (*fgp_getattr_t)(FGP_GETATTR_PARAMS);

enum fgp_stat_kind {
	FGP_STAT_KIND_APP,
	FGP_STAT_KIND_DATA,
};

struct fgp_stat_target {
	struct inode *inode;
	const struct inode_operations *orig_iop;
	struct inode_operations *fake_iop;
	fgp_getattr_t orig_getattr;
	unsigned int kind;
};

#define FGP_STAT_MAX_TARGETS 4
#ifdef MODULE
static bool fgp_skip_stat;
module_param_named(fgp_skip_stat, fgp_skip_stat, bool, 0000);
MODULE_PARM_DESC(fgp_skip_stat, "skip the parent directory stat guard");
#endif
static struct fgp_stat_target fgp_stat_targets[FGP_STAT_MAX_TARGETS];
static unsigned int fgp_stat_target_count;
static fgp_getattr_t fgp_stat_fallback_getattr;

static int (*fgp_stat_kern_path_fn)(const char *name, unsigned int flags,
				    struct path *path);
static void (*fgp_stat_path_put_fn)(const struct path *path);

static noinline __nocfi int fgp_stat_kern_path(const char *name,
					       struct path *path)
{
	int (*fn)(const char *, unsigned int, struct path *) =
		READ_ONCE(fgp_stat_kern_path_fn);

	if (!fn)
		return -ENOENT;
	return fn(name, 0, path);
}

static noinline __nocfi void fgp_stat_path_put(const struct path *path)
{
	void (*fn)(const struct path *) = READ_ONCE(fgp_stat_path_put_fn);

	if (fn)
		fn(path);
}

static u64 fgp_stat_scale_u64(u64 value, u64 visible, u64 entries)
{
	if (!entries || !value)
		return value;
	if (value > (~0ULL - entries / 2) / entries)
		return value;
	return div_u64(value * visible + entries / 2, entries);
}

static void fgp_stat_adjust(struct fgp_stat_target *target,
			    struct kstat *stat)
{
	unsigned int app_hidden = 0, data_hidden = 0, hidden;
	unsigned int entries, visible;
	u64 blksz, unit;
	int caller;

	if (stat->nlink <= 2)
		return;
	caller = fgp_zwc_caller_appid();
	if (caller < MIN_APP_PROCESS_UID || caller > MAX_APP_PROCESS_UID)
		return;
	if (!fgp_policy_caller_stats((unsigned int)caller, &app_hidden,
				     &data_hidden))
		return;

	hidden = target->kind == FGP_STAT_KIND_APP ? app_hidden : data_hidden;
	if (!hidden)
		return;
	entries = (unsigned int)stat->nlink - 2;
	if (hidden > entries)
		hidden = entries;
	visible = entries - hidden;
	stat->nlink -= hidden;

	/*
	 * Keep size and blocks aligned to the file system allocation unit:
	 * directories on ext4/f2fs report block-multiple sizes and st_blocks
	 * in 512-byte sectors, so an unaligned scaled value would itself be
	 * suspicious.  Fall back to the fs block size when blksize is odd.
	 */
	blksz = stat->blksize;
	if (blksz < 512 || (blksz & 511))
		blksz = 4096;
	unit = div_u64(blksz, 512);

	if (stat->size > 0) {
		u64 size = (u64)stat->size;

		if (size >= blksz && size % blksz == 0) {
			u64 size_units =
				fgp_stat_scale_u64(size / blksz, visible, entries);

			/* A real directory never reports zero blocks. */
			if (!size_units)
				size_units = 1;
			stat->size = (loff_t)(size_units * blksz);
		} else {
			stat->size = (loff_t)fgp_stat_scale_u64(size, visible,
							       entries);
		}
	}
	if (stat->blocks > 0) {
		u64 orig_fs_blocks =
			div_u64((u64)stat->blocks + unit / 2, unit);
		u64 scaled_fs = fgp_stat_scale_u64(orig_fs_blocks, visible,
						   entries);

		if (!scaled_fs)
			scaled_fs = 1;
		stat->blocks = (blkcnt_t)(scaled_fs * unit);
	}
}

static int fgp_stat_getattr(FGP_GETATTR_PARAMS)
{
	struct inode *inode = path && path->dentry ?
			      d_inode(path->dentry) : NULL;
	struct fgp_stat_target *target = NULL;
	unsigned int i;
	int ret;

	for (i = 0; i < fgp_stat_target_count; i++) {
		if (fgp_stat_targets[i].inode == inode) {
			target = &fgp_stat_targets[i];
			break;
		}
	}
	if (!target) {
		if (!fgp_stat_fallback_getattr)
			return -EOPNOTSUPP;
		return fgp_stat_fallback_getattr(FGP_GETATTR_ARGS);
	}
	ret = target->orig_getattr(FGP_GETATTR_ARGS);
	if (!ret && READ_ONCE(fgp_hooks_armed))
		fgp_stat_adjust(target, stat);
	return ret;
}

static int fgp_stat_add_target(const char *pathname, unsigned int kind)
{
	struct path path;
	struct inode *inode;
	struct inode_operations *fake;
	struct fgp_stat_target *target;
	unsigned int i;
	int ret;

	ret = fgp_stat_kern_path(pathname, &path);
	if (ret) {
		pr_info("stat: cannot resolve %s: %d\n", pathname, ret);
		return ret;
	}
	inode = d_inode(path.dentry);
	if (!inode) {
		fgp_stat_path_put(&path);
		return -ENOENT;
	}
	for (i = 0; i < fgp_stat_target_count; i++) {
		if (fgp_stat_targets[i].inode == inode) {
			fgp_stat_path_put(&path);
			return 0;
		}
	}
	if (fgp_stat_target_count >= FGP_STAT_MAX_TARGETS ||
	    !inode->i_op || !inode->i_op->getattr) {
		fgp_stat_path_put(&path);
		return -EOPNOTSUPP;
	}
	if (!igrab(inode)) {
		fgp_stat_path_put(&path);
		return -ENOENT;
	}
	fake = kmemdup(inode->i_op, sizeof(*fake), GFP_KERNEL);
	if (!fake) {
		iput(inode);
		fgp_stat_path_put(&path);
		return -ENOMEM;
	}
	target = &fgp_stat_targets[fgp_stat_target_count];
	target->inode = inode;
	target->orig_iop = inode->i_op;
	target->orig_getattr = inode->i_op->getattr;
	target->kind = kind;
	fake->getattr = fgp_stat_getattr;
	target->fake_iop = fake;
	if (!fgp_stat_fallback_getattr)
		fgp_stat_fallback_getattr = target->orig_getattr;
	inode_lock(inode);
	WRITE_ONCE(inode->i_op, (const struct inode_operations *)fake);
	inode_unlock(inode);
	fgp_stat_target_count++;
	pr_info("stat: guarding %s (kind %u)\n", pathname, kind);
	fgp_stat_path_put(&path);
	return 0;
}

int fgp_stat_init(void)
{
	int ret = -ENOENT;

	fgp_stat_kern_path_fn = (typeof(fgp_stat_kern_path_fn))
		kallsyms_lookup_name("kern_path");
	fgp_stat_path_put_fn = (typeof(fgp_stat_path_put_fn))
		kallsyms_lookup_name("path_put");
	if (!fgp_stat_kern_path_fn || !fgp_stat_path_put_fn) {
		pr_warn("stat: kern_path/path_put unavailable\n");
		return -ENOENT;
	}

	if (!fgp_stat_add_target("/data/app", FGP_STAT_KIND_APP))
		ret = 0;
	if (!fgp_stat_add_target("/data/user/0", FGP_STAT_KIND_DATA))
		ret = 0;
	if (!fgp_stat_add_target("/data/data", FGP_STAT_KIND_DATA))
		ret = 0;
	if (!fgp_stat_add_target("/data/user_de/0", FGP_STAT_KIND_DATA))
		ret = 0;
	if (ret)
		pr_warn("stat: no parent directory guarded\n");
	return ret;
}

void fgp_stat_exit(void)
{
	unsigned int i;

	for (i = 0; i < fgp_stat_target_count; i++) {
		struct fgp_stat_target *target = &fgp_stat_targets[i];

		if (target->inode &&
		    READ_ONCE(target->inode->i_op) ==
			    (const struct inode_operations *)target->fake_iop) {
			inode_lock(target->inode);
			WRITE_ONCE(target->inode->i_op, target->orig_iop);
			inode_unlock(target->inode);
		}
	}
	if (fgp_stat_target_count)
		synchronize_rcu();
	for (i = 0; i < fgp_stat_target_count; i++) {
		struct fgp_stat_target *target = &fgp_stat_targets[i];

		if (target->inode)
			iput(target->inode);
		kfree(target->fake_iop);
	}
	memset(fgp_stat_targets, 0, sizeof(fgp_stat_targets));
	fgp_stat_target_count = 0;
	fgp_stat_fallback_getattr = NULL;
}
