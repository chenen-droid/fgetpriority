// SPDX-License-Identifier: GPL-2.0-only
/* Modified by chenen-droid, 2026 (fgetpriority-next fork). */
/*
 * Zero-width character path guard.
 *
 * Android's FUSE daemon compares paths with ASCII case folding while the
 * kernel's casefold normalizes with NFDICF, which also removes
 * Default_Ignorable_Code_Point characters.  A component such as
 * "Android<U+200B>/data" therefore looks like an ordinary path to userspace
 * but resolves to Android/data in the kernel, letting an untrusted app probe
 * package existence under /storage/emulated/0/Android/data.
 *
 * The guard wraps link_path_walk(), the single path resolution entry shared
 * by every path based syscall, and turns such lookups from untrusted app UIDs
 * into -ENOENT before VFS/FUSE/BPF sees them.  The wrapper is installed by
 * patching the three call sites in fs/namei.c; when this module's handler is
 * out of direct BL reach a near-island veneer page is used, and a kprobe on
 * link_path_walk remains the last-resort fallback.
 */
#include <asm/ptrace.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/kconfig.h>
#include <linux/kprobes.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/rcupdate.h>
#include <linux/stddef.h>
#include <linux/string.h>

#include "zwc.h"

#ifndef LOOKUP_IN_ROOT
#define LOOKUP_IN_ROOT 0x100000
#endif

#if defined(__GNUC__) && !defined(__clang__)
#define FGP_ZWC_KEEP_SYMBOL __attribute__((used)) noinline \
	__attribute__((optimize("no-optimize-sibling-calls")))
#else
#define FGP_ZWC_KEEP_SYMBOL __attribute__((used)) noinline \
	__attribute__((disable_tail_calls))
#endif

#define FGP_ZWC_PATH_MAX	4096u
#define FGP_ZWC_MAX_COMPS	256u
#define FGP_ZWC_MAX_BASE	128u
#define FGP_ZWC_BASE_STEPS	256u
#define FGP_HIDE_BASE_BYTES	512u

#define FGP_ZWC_KIND_MASK	0x0fu
#define FGP_ZWC_SUSPICIOUS	0x80u
#define FGP_ZWC_KIND_OTHER	0u
#define FGP_ZWC_KIND_ANDROID	1u
#define FGP_ZWC_KIND_DATA	2u
#define FGP_ZWC_KIND_OBB	3u
#define FGP_ZWC_KIND_MEDIA	4u
#define FGP_ZWC_KIND_USER	5u
#define FGP_ZWC_KIND_ZERO	6u
#define FGP_ZWC_KIND_USER_DE	7u
#define FGP_ZWC_KIND_MISC	8u
#define FGP_ZWC_KIND_PROFILES	9u
#define FGP_ZWC_KIND_CUR	10u
#define FGP_ZWC_KIND_REF	11u
#define FGP_ZWC_KIND_NUM	12u

#ifndef FGP_ZWC_KPTR_MIN
#define FGP_ZWC_KPTR_MIN	0xffff000000000000UL
#endif

/*
 * With randstruct disabled, nameidata and dentry keep their natural layout,
 * which has been unchanged across 5.10-6.18.  Such kernels can use the
 * natural offsets even when BTF is unavailable (e.g. Android 12 5.10 GKI).
 * Randomized kernels still require the layout parsed from vmlinux BTF.
 */
#if IS_ENABLED(CONFIG_RANDSTRUCT) || \
	IS_ENABLED(CONFIG_RANDSTRUCT_FULL) || \
	IS_ENABLED(CONFIG_RANDSTRUCT_PERFORMANCE) || \
	IS_ENABLED(CONFIG_GCC_PLUGIN_RANDSTRUCT) || \
	IS_ENABLED(CONFIG_GCC_PLUGIN_RANDSTRUCT_PERFORMANCE)
#define FGP_ZWC_RANDSTRUCT 1
#else
#define FGP_ZWC_RANDSTRUCT 0
#endif

/* Fixed prefix of struct nameidata (defined in fs/namei.c). */
struct fgp_zwc_nameidata_prefix {
	struct path path;
	struct qstr last;
	struct path root;
	struct inode *inode;
	unsigned int flags;
};

#define FGP_ZWC_NATURAL_ND_DENTRY_OFF \
	(offsetof(struct fgp_zwc_nameidata_prefix, path) + \
	 offsetof(struct path, dentry))
#define FGP_ZWC_NATURAL_ND_FLAGS_OFF \
	offsetof(struct fgp_zwc_nameidata_prefix, flags)
#define FGP_ZWC_NATURAL_DENTRY_PARENT_OFF \
	offsetof(struct dentry, d_parent)

/*
 * Layout offsets come from BTF userspace, or natural layout if randstruct off.
 * They are packed into one 64-bit word so a reader takes a consistent snapshot
 * even when userspace replaces a tentative natural preset with the real BTF
 * layout: bits 0..10 nd_dentry_off, 11..21 nd_flags_off, 22..31 d_parent_off,
 * bit 62 natural preset marker, bit 63 valid.
 */
#define FGP_ZWC_LAYOUT_VALID	(1ULL << 63)
#define FGP_ZWC_LAYOUT_NATURAL	(1ULL << 62)
#define FGP_ZWC_LAYOUT_D_MASK	0x7ffULL
#define FGP_ZWC_LAYOUT_F_MASK	0x7ffULL
#define FGP_ZWC_LAYOUT_P_MASK	0x3ffULL

struct fgp_zwc_layout {
	unsigned int nd_dentry_off;
	unsigned int nd_flags_off;
	unsigned int dentry_parent_off;
};

static u64 fgp_zwc_layout_word;

static inline bool fgp_zwc_layout_snapshot(struct fgp_zwc_layout *layout)
{
	u64 word = READ_ONCE(fgp_zwc_layout_word);

	if (!(word & FGP_ZWC_LAYOUT_VALID))
		return false;
	layout->nd_dentry_off = (unsigned int)(word & FGP_ZWC_LAYOUT_D_MASK);
	layout->nd_flags_off =
		(unsigned int)((word >> 11) & FGP_ZWC_LAYOUT_F_MASK);
	layout->dentry_parent_off =
		(unsigned int)((word >> 22) & FGP_ZWC_LAYOUT_P_MASK);
	return true;
}

static struct fgp_raw_plan raw_zwc_plan;
static struct kprobe *fgp_zwc_kp;
static int (*fgp_zwc_link_path_walk_fn)(const char *name, void *nd);
static void (*fgp_zwc_take_name_fn)(struct name_snapshot *snap,
				    struct dentry *dentry);
static void (*fgp_zwc_release_name_fn)(struct name_snapshot *snap);

static noinline __nocfi void fgp_zwc_call_take_name(struct name_snapshot *snap,
						    struct dentry *dentry)
{
	void (*fn)(struct name_snapshot *, struct dentry *) =
		READ_ONCE(fgp_zwc_take_name_fn);

	if (fn)
		fn(snap, dentry);
}

static noinline __nocfi void
fgp_zwc_call_release_name(struct name_snapshot *snap)
{
	void (*fn)(struct name_snapshot *) =
		READ_ONCE(fgp_zwc_release_name_fn);

	if (fn)
		fn(snap);
}

struct fgp_zwc_parse {
	unsigned char comps[FGP_ZWC_MAX_COMPS];
	unsigned int n;
	bool overflow;
	bool blocked;
};

static inline bool fgp_zwc_ptr_ok(const void *ptr)
{
	uintptr_t value = (uintptr_t)ptr;

	return value >= (uintptr_t)FGP_ZWC_KPTR_MIN && !IS_ERR(ptr);
}

static inline void *fgp_zwc_read_ptr(const void *base, unsigned int off)
{
	void **slot = (void **)((char *)base + off);

	return READ_ONCE(*slot);
}

static inline unsigned int fgp_zwc_read_u32(const void *base,
					    unsigned int off)
{
	unsigned int *slot = (unsigned int *)((char *)base + off);

	return READ_ONCE(*slot);
}

unsigned int fgp_zwc_state(void)
{
	struct fgp_zwc_layout layout = { 0 };
	unsigned int mode;
	bool base_ready;

	if (READ_ONCE(raw_zwc_plan.published))
		mode = FGP_ZWC_MODE_RAW;
	else if (READ_ONCE(fgp_zwc_kp))
		mode = FGP_ZWC_MODE_KPROBE;
	else
		mode = FGP_ZWC_MODE_OFF;

	base_ready = fgp_zwc_layout_snapshot(&layout) &&
		     READ_ONCE(fgp_zwc_take_name_fn) &&
		     READ_ONCE(fgp_zwc_release_name_fn);
	return (mode << FGP_ZWC_MODE_SHIFT) |
	       (base_ready ? FGP_ZWC_LAYOUT_READY : 0u);
}

static u64 fgp_zwc_layout_pack(const struct fgp_layout *layout)
{
	return ((u64)layout->nameidata_dentry_off & FGP_ZWC_LAYOUT_D_MASK) |
	       (((u64)layout->nameidata_flags_off & FGP_ZWC_LAYOUT_F_MASK) << 11) |
	       (((u64)layout->dentry_parent_off & FGP_ZWC_LAYOUT_P_MASK) << 22) |
	       FGP_ZWC_LAYOUT_VALID;
}

static int fgp_zwc_install_layout(const struct fgp_layout *layout,
				  bool natural)
{
	u64 base = fgp_zwc_layout_pack(layout);
	u64 want = base | (natural ? FGP_ZWC_LAYOUT_NATURAL : 0);
	u64 old = READ_ONCE(fgp_zwc_layout_word);

	for (;;) {
		if (old & FGP_ZWC_LAYOUT_VALID) {
			if ((old & ~FGP_ZWC_LAYOUT_NATURAL) == base) {
				/*
				 * Same offsets.  A real BTF confirmation retires
				 * the tentative natural marker so later conflicting
				 * layouts are rejected.
				 */
				if (!natural && (old & FGP_ZWC_LAYOUT_NATURAL)) {
					if (cmpxchg(&fgp_zwc_layout_word, old,
						    base) == old)
						return 0;
					old = READ_ONCE(fgp_zwc_layout_word);
					continue;
				}
				return 0;
			}
			/*
			 * The natural preset is only a guess from the module build
			 * configuration.  The BTF layout describes the running
			 * kernel and is authoritative, so it may replace a natural
			 * preset.  Conflicting BTF layouts are rejected, and the
			 * natural preset never overrides BTF.
			 */
			if (natural || !(old & FGP_ZWC_LAYOUT_NATURAL))
				return -EBUSY;
		}
		if (cmpxchg(&fgp_zwc_layout_word, old, want) == old) {
			if (old & FGP_ZWC_LAYOUT_VALID)
				pr_info("zwc: BTF layout replaces natural preset\n");
			pr_info("zwc: layout ready (nd_dentry=%u nd_flags=%u d_parent=%u)\n",
				layout->nameidata_dentry_off,
				layout->nameidata_flags_off,
				layout->dentry_parent_off);
			return 0;
		}
		old = READ_ONCE(fgp_zwc_layout_word);
	}
}

int fgp_zwc_set_layout(const struct fgp_layout *layout)
{
	if (!layout || layout->version != FGP_LAYOUT_VERSION)
		return -EINVAL;
	if ((layout->nameidata_dentry_off & 7u) ||
	    layout->nameidata_dentry_off > 1024u)
		return -EINVAL;
	if ((layout->nameidata_flags_off & 3u) ||
	    layout->nameidata_flags_off > 1024u)
		return -EINVAL;
	if ((layout->dentry_parent_off & 7u) ||
	    layout->dentry_parent_off > 512u)
		return -EINVAL;

	return fgp_zwc_install_layout(layout, false);
}

/*
 * Older kernels may lack vmlinux BTF; check for its symbols at runtime
 * instead of trusting the module build configuration.  When BTF exists we
 * wait for the userspace layout and never rely on the natural preset, so a
 * running kernel with a different config (RANDSTRUCT, LOCKDEP, PREEMPT_RT)
 * cannot get wrong offsets baked in before userspace reports the real ones.
 */
#if !FGP_ZWC_RANDSTRUCT
static bool fgp_zwc_runtime_has_btf(void)
{
	uintptr_t start = kallsyms_lookup_name("__start_BTF");
	uintptr_t stop = kallsyms_lookup_name("__stop_BTF");
	uintptr_t btf_var = kallsyms_lookup_name("btf_vmlinux");
	void *btf_ptr = NULL;

	if (start && stop && stop > start)
		return true;
	/*
	 * btf_vmlinux is a plain global even on kernels built without vmlinux
	 * BTF (it stays NULL), so only trust it when it points to a parsed BTF
	 * object.  The sysfs file comes from the same vmlinux BTF data.
	 */
	if (btf_var &&
	    copy_from_kernel_nofault(&btf_ptr, (const void *)btf_var,
				     sizeof(btf_ptr)) == 0 && btf_ptr)
		return true;
	return false;
}
#endif

static void fgp_zwc_use_natural_layout(void)
{
#if FGP_ZWC_RANDSTRUCT
	pr_info("zwc: randstruct build; waiting for BTF layout\n");
#else
	const struct fgp_layout layout = {
		.version = FGP_LAYOUT_VERSION,
		.nameidata_dentry_off = FGP_ZWC_NATURAL_ND_DENTRY_OFF,
		.nameidata_flags_off = FGP_ZWC_NATURAL_ND_FLAGS_OFF,
		.dentry_parent_off = FGP_ZWC_NATURAL_DENTRY_PARENT_OFF,
	};
	int ret;

	if (fgp_zwc_runtime_has_btf()) {
		pr_info("zwc: vmlinux BTF present; waiting for userspace layout\n");
		return;
	}
	ret = fgp_zwc_install_layout(&layout, true);
	if (ret)
		pr_warn("zwc: natural layout fallback failed: %d\n", ret);
	else
		pr_info("zwc: natural layout ready (randstruct disabled)\n");
#endif
}

static inline bool fgp_zwc_appid_untrusted(int appid)
{
	return (appid >= MIN_APP_PROCESS_UID && appid <= MAX_APP_PROCESS_UID) ||
	       (appid >= MIN_ISOLATED_PROCESS_UID &&
		appid <= MAX_ISOLATED_PROCESS_UID);
}

/*
 * Only consult the birth-identity tag for isolated processes.  A root process
 * forked from an app keeps that app's tag, and must not inherit its hiding
 * rules (or zero-width restrictions) after dropping out of the app range.
 */
static inline int fgp_zwc_caller_appid(void)
{
	int uid = (int)current_uid().val;
	int appid = getpriority_normalize_appid(uid);

	if (appid >= MIN_ISOLATED_PROCESS_UID &&
	    appid <= MAX_ISOLATED_PROCESS_UID)
		return getpriority_caller_appid(uid);
	return appid;
}

/*
 * Absolute paths outside these roots cannot reach Android/{data,obb,media}
 * or a package's private data directory.  Skip only paths with a
 * canonical-looking root; any "."/".." component falls back to full parsing
 * so path tricks cannot bypass the hide check.
 */
static bool fgp_zwc_hide_prefix(const char *name)
{
	while (name[0] == '/')
		name++;
	return !strncmp(name, "storage/", 8) ||
	       !strncmp(name, "sdcard/", 7) ||
	       !strncmp(name, "mnt/", 4) ||
	       !strncmp(name, "data/media/", 11) ||
	       !strncmp(name, "data/data/", 10) ||
	       !strncmp(name, "data/user/", 10) ||
	       !strncmp(name, "data/user_de/", 13) ||
	       !strncmp(name, "data/misc/profiles/", 19);
}

/*
 * Turn a path component into a compact descriptor.  The ASCII skeleton has
 * every non-printable/non-ASCII byte removed; a match against Android/data
 * directory names is only meaningful when the suspicious bit is set, which
 * is also true for every zero-width or other Unicode insertion.
 */
static unsigned char fgp_zwc_classify(const char *s, unsigned int len)
{
	char skel[8];
	unsigned int n = 0;
	unsigned int i;
	bool suspicious = false;
	bool too_long = false;
	unsigned char kind = FGP_ZWC_KIND_OTHER;

	for (i = 0; i < len; i++) {
		unsigned char c = (unsigned char)s[i];

		if (c < 0x20 || c > 0x7e) {
			suspicious = true;
			continue;
		}
		if (c >= 'A' && c <= 'Z')
			c += 'a' - 'A';
		if (n < sizeof(skel))
			skel[n++] = (char)c;
		else
			too_long = true;
	}

	if (!too_long) {
		if (n == 7 && memcmp(skel, "android", 7) == 0)
			kind = FGP_ZWC_KIND_ANDROID;
		else if (n == 4 && memcmp(skel, "data", 4) == 0)
			kind = FGP_ZWC_KIND_DATA;
		else if (n == 4 && memcmp(skel, "user", 4) == 0)
			kind = FGP_ZWC_KIND_USER;
		else if (n == 7 && memcmp(skel, "user_de", 7) == 0)
			kind = FGP_ZWC_KIND_USER_DE;
		else if (n == 4 && memcmp(skel, "misc", 4) == 0)
			kind = FGP_ZWC_KIND_MISC;
		else if (n == 8 && memcmp(skel, "profiles", 8) == 0)
			kind = FGP_ZWC_KIND_PROFILES;
		else if (n == 3 && memcmp(skel, "cur", 3) == 0)
			kind = FGP_ZWC_KIND_CUR;
		else if (n == 3 && memcmp(skel, "ref", 3) == 0)
			kind = FGP_ZWC_KIND_REF;
		else if (n == 3 && memcmp(skel, "obb", 3) == 0)
			kind = FGP_ZWC_KIND_OBB;
		else if (n == 5 && memcmp(skel, "media", 5) == 0)
			kind = FGP_ZWC_KIND_MEDIA;
		else if (n == 1 && skel[0] == '0')
			kind = FGP_ZWC_KIND_ZERO;
		else if (n >= 1 && n <= 3) {
			unsigned int j;

			for (j = 0; j < n; j++)
				if (skel[j] < '0' || skel[j] > '9')
					break;
			if (j == n)
				kind = FGP_ZWC_KIND_NUM;
		}
	}

	return (unsigned char)(kind | (suspicious ? FGP_ZWC_SUSPICIOUS : 0));
}

static bool fgp_zwc_dir_kind(unsigned int kind)
{
	return kind == FGP_ZWC_KIND_DATA || kind == FGP_ZWC_KIND_OBB ||
	       kind == FGP_ZWC_KIND_MEDIA;
}

static void fgp_zwc_push(struct fgp_zwc_parse *st, unsigned char enc)
{
	unsigned int idx, kind, prev_kind;

	if (st->n >= FGP_ZWC_MAX_COMPS) {
		st->overflow = true;
		return;
	}
	idx = st->n++;
	st->comps[idx] = enc;
	if (st->blocked)
		return;

	kind = enc & FGP_ZWC_KIND_MASK;
	if (idx >= 1) {
		prev_kind = st->comps[idx - 1] & FGP_ZWC_KIND_MASK;
		if (prev_kind == FGP_ZWC_KIND_ANDROID && fgp_zwc_dir_kind(kind) &&
		    ((st->comps[idx - 1] | enc) & FGP_ZWC_SUSPICIOUS)) {
			st->blocked = true;
			return;
		}
	}
	if (idx >= 2) {
		prev_kind = st->comps[idx - 1] & FGP_ZWC_KIND_MASK;
		if ((st->comps[idx - 2] & FGP_ZWC_KIND_MASK) ==
			    FGP_ZWC_KIND_ANDROID &&
		    fgp_zwc_dir_kind(prev_kind) &&
		    ((st->comps[idx - 2] | st->comps[idx - 1] | enc) &
		     FGP_ZWC_SUSPICIOUS))
			st->blocked = true;
	}
}

static void fgp_zwc_parse_str(struct fgp_zwc_parse *st, const char *s,
			      unsigned int len)
{
	unsigned int i = 0;

	while (i < len) {
		unsigned int start, end, clen;

		while (i < len && s[i] == '/')
			i++;
		if (i >= len)
			break;
		start = i;
		while (i < len && s[i] != '/')
			i++;
		end = i;
		clen = end - start;

		if (clen == 1 && s[start] == '.')
			continue;
		if (clen == 2 && s[start] == '.' && s[start + 1] == '.') {
			if (st->n)
				st->n--;
			continue;
		}
		fgp_zwc_push(st, fgp_zwc_classify(s + start, clen));
	}
}

/*
 * Collect base path components from a dentry chain into reverse order
 * (leaf first).  The base dentry is walked under RCU; field offsets come
 * from BTF so randomized struct layouts are safe.
 */
static unsigned int fgp_zwc_collect_base(struct dentry *dentry,
					 unsigned int off,
					 unsigned char *rev,
					 unsigned int max, bool *overflow)
{
	struct dentry *cur = dentry;
	unsigned int count = 0;
	unsigned int steps = 0;

	if (!READ_ONCE(fgp_zwc_take_name_fn) ||
	    !READ_ONCE(fgp_zwc_release_name_fn))
		return 0;

	rcu_read_lock();
	while (fgp_zwc_ptr_ok(cur) && steps < FGP_ZWC_BASE_STEPS) {
		struct name_snapshot snap;
		struct dentry *parent;

		steps++;
		fgp_zwc_call_take_name(&snap, cur);
		if (snap.name.name && snap.name.len &&
		    !(snap.name.len == 1 && snap.name.name[0] == '/')) {
			if (count >= max) {
				*overflow = true;
				fgp_zwc_call_release_name(&snap);
				break;
			}
			rev[count++] =
				fgp_zwc_classify(snap.name.name, snap.name.len);
		}
		fgp_zwc_call_release_name(&snap);

		parent = (struct dentry *)fgp_zwc_read_ptr(cur, off);
		if (!fgp_zwc_ptr_ok(parent) || parent == cur)
			break;
		cur = parent;
	}
	rcu_read_unlock();
	if (steps >= FGP_ZWC_BASE_STEPS)
		*overflow = true;
	return count;
}

static bool fgp_zwc_seq_blocked(const struct fgp_zwc_parse *st)
{
	unsigned int i;

	for (i = 0; i < st->n; i++) {
		unsigned int kind, next_kind, last, j;

		kind = st->comps[i] & FGP_ZWC_KIND_MASK;
		if (kind != FGP_ZWC_KIND_ANDROID || i + 1 >= st->n)
			continue;
		next_kind = st->comps[i + 1] & FGP_ZWC_KIND_MASK;
		if (!fgp_zwc_dir_kind(next_kind))
			continue;

		last = (i + 2 < st->n) ? i + 2 : i + 1;
		/*
		 * A suspicious byte anywhere up to the Android/{data,obb,media}
		 * directory can bypass the storage lookup, for example a
		 * zero-width character inserted into "emulated/0" before
		 * listing Android/data.  Components after the package name
		 * stay allowed so ordinary non-ASCII file names keep working.
		 */
		for (j = 0; j <= last; j++) {
			if (st->comps[j] & FGP_ZWC_SUSPICIOUS)
				return true;
		}
	}
	return false;
}

/*
 * Hide ordinary (non-zero-width) lookups of package paths whose package is
 * hidden from the caller by the HMA-OSS pair table: shared-storage
 * Android/{data,obb,media}/<pkg>, /data/data/<pkg>, /data/user/<n>/<pkg>,
 * /data/user_de/<n>/<pkg>, /data/misc/profiles/cur/<n>/<pkg> and
 * /data/misc/profiles/ref/[<n>/]<pkg>.  Package names come from the name
 * table synced over netlink.
 */
struct fgp_hide_parse {
	unsigned char kinds[FGP_ZWC_MAX_COMPS];
	unsigned int n;
	bool blocked;
	bool overflow;
};

struct fgp_hide_base {
	unsigned char kinds[FGP_ZWC_MAX_BASE];
	unsigned short offs[FGP_ZWC_MAX_BASE];
	unsigned char lens[FGP_ZWC_MAX_BASE];
	unsigned int used;
	char bytes[FGP_HIDE_BASE_BYTES];
};

static inline bool fgp_hide_uid_kind(unsigned int kind)
{
	return kind == FGP_ZWC_KIND_ZERO || kind == FGP_ZWC_KIND_NUM;
}

static inline unsigned int fgp_hide_kind(const struct fgp_hide_parse *st,
					 unsigned int i)
{
	return st->kinds[i] & FGP_ZWC_KIND_MASK;
}

static bool fgp_hide_path_match(const struct fgp_hide_parse *st,
				unsigned int idx, unsigned char enc)
{
	unsigned int i, first;
	unsigned int prev2_kind = st->kinds[idx - 2] & FGP_ZWC_KIND_MASK;
	unsigned int prev_kind = st->kinds[idx - 1] & FGP_ZWC_KIND_MASK;

	if (prev2_kind == FGP_ZWC_KIND_ANDROID &&
	    fgp_zwc_dir_kind(prev_kind)) {
		first = idx - 2;
	} else if (idx == 2 && fgp_hide_kind(st, 0) == FGP_ZWC_KIND_DATA &&
		   fgp_hide_kind(st, 1) == FGP_ZWC_KIND_DATA) {
		first = 0;
	} else if (idx == 3 && fgp_hide_kind(st, 0) == FGP_ZWC_KIND_DATA &&
		   fgp_hide_kind(st, 1) == FGP_ZWC_KIND_USER &&
		   fgp_hide_uid_kind(fgp_hide_kind(st, 2))) {
		first = 0;
	} else if (idx == 3 && fgp_hide_kind(st, 0) == FGP_ZWC_KIND_DATA &&
		   fgp_hide_kind(st, 1) == FGP_ZWC_KIND_USER_DE &&
		   fgp_hide_uid_kind(fgp_hide_kind(st, 2))) {
		first = 0;
	} else if (idx == 4 && fgp_hide_kind(st, 0) == FGP_ZWC_KIND_DATA &&
		   fgp_hide_kind(st, 1) == FGP_ZWC_KIND_MISC &&
		   fgp_hide_kind(st, 2) == FGP_ZWC_KIND_PROFILES &&
		   fgp_hide_kind(st, 3) == FGP_ZWC_KIND_REF) {
		first = 0;
	} else if (idx == 5 && fgp_hide_kind(st, 0) == FGP_ZWC_KIND_DATA &&
		   fgp_hide_kind(st, 1) == FGP_ZWC_KIND_MISC &&
		   fgp_hide_kind(st, 2) == FGP_ZWC_KIND_PROFILES &&
		   fgp_hide_kind(st, 3) == FGP_ZWC_KIND_CUR &&
		   fgp_hide_uid_kind(fgp_hide_kind(st, 4))) {
		first = 0;
	} else if (idx == 5 && fgp_hide_kind(st, 0) == FGP_ZWC_KIND_DATA &&
		   fgp_hide_kind(st, 1) == FGP_ZWC_KIND_MISC &&
		   fgp_hide_kind(st, 2) == FGP_ZWC_KIND_PROFILES &&
		   fgp_hide_kind(st, 3) == FGP_ZWC_KIND_REF &&
		   fgp_hide_uid_kind(fgp_hide_kind(st, 4))) {
		first = 0;
	} else {
		return false;
	}
	if (enc & FGP_ZWC_SUSPICIOUS)
		return false;
	for (i = first; i < idx; i++)
		if (st->kinds[i] & FGP_ZWC_SUSPICIOUS)
			return false;
	return true;
}

static void fgp_hide_push(struct fgp_hide_parse *st, const char *raw,
			  unsigned int len, unsigned char enc,
			  int caller_appid)
{
	unsigned int idx, target;

	if (st->n >= FGP_ZWC_MAX_COMPS) {
		st->overflow = true;
		return;
	}
	idx = st->n++;
	st->kinds[idx] = enc;
	if (st->blocked || idx < 2)
		return;
	if (!fgp_hide_path_match(st, idx, enc))
		return;
	if (!raw || !len || len > FGP_NAME_MAX_LEN)
		return;

	target = fgp_policy_appid_by_name_ci(raw, len);
	if (target && (int)target != caller_appid &&
	    fgp_policy_should_hide((unsigned int)caller_appid, target))
		st->blocked = true;
}

static inline bool fgp_hide_ascii_eq(const char *s, const char *lower,
				     unsigned int len)
{
	unsigned int i;

	for (i = 0; i < len; i++) {
		char c = s[i];

		if (c >= 'A' && c <= 'Z')
			c += 'a' - 'A';
		if (c != lower[i])
			return false;
	}
	return true;
}

/* Pure ASCII path: only the few known directory names need byte compares. */
static unsigned char fgp_hide_classify_ascii(const char *s, unsigned int len)
{
	if (len == 7 && fgp_hide_ascii_eq(s, "android", 7))
		return FGP_ZWC_KIND_ANDROID;
	if (len == 4) {
		if (fgp_hide_ascii_eq(s, "data", 4))
			return FGP_ZWC_KIND_DATA;
		if (fgp_hide_ascii_eq(s, "user", 4))
			return FGP_ZWC_KIND_USER;
		if (fgp_hide_ascii_eq(s, "misc", 4))
			return FGP_ZWC_KIND_MISC;
	}
	if (len == 7 && fgp_hide_ascii_eq(s, "user_de", 7))
		return FGP_ZWC_KIND_USER_DE;
	if (len == 8 && fgp_hide_ascii_eq(s, "profiles", 8))
		return FGP_ZWC_KIND_PROFILES;
	if (len == 3 && fgp_hide_ascii_eq(s, "obb", 3))
		return FGP_ZWC_KIND_OBB;
	if (len == 3 && fgp_hide_ascii_eq(s, "cur", 3))
		return FGP_ZWC_KIND_CUR;
	if (len == 3 && fgp_hide_ascii_eq(s, "ref", 3))
		return FGP_ZWC_KIND_REF;
	if (len == 5 && fgp_hide_ascii_eq(s, "media", 5))
		return FGP_ZWC_KIND_MEDIA;
	if (len == 1 && s[0] == '0')
		return FGP_ZWC_KIND_ZERO;
	if (len >= 1 && len <= 3) {
		unsigned int i;

		for (i = 0; i < len; i++)
			if (s[i] < '0' || s[i] > '9')
				break;
		if (i == len)
			return FGP_ZWC_KIND_NUM;
	}
	return FGP_ZWC_KIND_OTHER;
}

static void fgp_hide_parse_str(struct fgp_hide_parse *st, const char *s,
			       unsigned int len, int caller_appid,
			       bool path_ascii)
{
	unsigned int i = 0;

	while (i < len) {
		unsigned int start, end, clen;
		unsigned char enc;

		while (i < len && s[i] == '/')
			i++;
		if (i >= len)
			break;
		start = i;
		while (i < len && s[i] != '/')
			i++;
		end = i;
		clen = end - start;

		if (clen == 1 && s[start] == '.')
			continue;
		if (clen == 2 && s[start] == '.' && s[start + 1] == '.') {
			if (st->n)
				st->n--;
			continue;
		}
		enc = path_ascii ? fgp_hide_classify_ascii(s + start, clen) :
				   fgp_zwc_classify(s + start, clen);
		fgp_hide_push(st, s + start, clen, enc, caller_appid);
	}
}

static unsigned int fgp_hide_collect_base(struct dentry *dentry,
					  unsigned int off,
					  struct fgp_hide_base *base)
{
	struct dentry *cur = dentry;
	unsigned int count = 0;
	unsigned int steps = 0;

	base->used = 0;
	if (!READ_ONCE(fgp_zwc_take_name_fn) ||
	    !READ_ONCE(fgp_zwc_release_name_fn))
		return 0;

	rcu_read_lock();
	while (fgp_zwc_ptr_ok(cur) && steps < FGP_ZWC_BASE_STEPS) {
		struct name_snapshot snap;
		struct dentry *parent;

		steps++;
		fgp_zwc_call_take_name(&snap, cur);
		if (snap.name.name && snap.name.len &&
		    !(snap.name.len == 1 && snap.name.name[0] == '/')) {
			if (count >= FGP_ZWC_MAX_BASE) {
				fgp_zwc_call_release_name(&snap);
				break;
			}
			base->kinds[count] =
				fgp_zwc_classify(snap.name.name, snap.name.len);
			if (snap.name.len <= FGP_NAME_MAX_LEN &&
			    snap.name.len <= FGP_HIDE_BASE_BYTES - base->used) {
				memcpy(base->bytes + base->used,
				       snap.name.name, snap.name.len);
				base->offs[count] = base->used;
				base->lens[count] =
					(unsigned char)snap.name.len;
				base->used += snap.name.len;
			} else {
				base->offs[count] = 0;
				base->lens[count] = 0;
			}
			count++;
		}
		fgp_zwc_call_release_name(&snap);

		parent = (struct dentry *)fgp_zwc_read_ptr(cur, off);
		if (!fgp_zwc_ptr_ok(parent) || parent == cur)
			break;
		cur = parent;
	}
	rcu_read_unlock();
	return count;
}

static noinline bool fgp_zwc_should_hide_pkg(const char *name, void *nd,
					     int caller_appid, unsigned int len,
					     bool ended, bool suspicious,
					     bool path_dots, bool ruled)
{
	struct fgp_hide_parse st;
	struct fgp_zwc_layout layout = { 0 };
	bool use_base = false;
	bool layout_ok;

	if (!ruled)
		return false;
	if (!ended)
		return true;

	layout_ok = fgp_zwc_layout_snapshot(&layout) && nd &&
		    fgp_zwc_ptr_ok(nd);
	if (layout_ok) {
		use_base = name[0] != '/';
		if (!use_base) {
			unsigned int flags =
				fgp_zwc_read_u32(nd, layout.nd_flags_off);

			if (flags & LOOKUP_IN_ROOT)
				use_base = true;
		}
	}
	/* Absolute paths outside the hidden package roots cannot match. */
	if (name[0] == '/' && !use_base && !path_dots &&
	    !fgp_zwc_hide_prefix(name))
		return false;

	st.n = 0;
	st.blocked = false;
	st.overflow = false;

	if (use_base) {
		struct dentry *base = (struct dentry *)
			fgp_zwc_read_ptr(nd, layout.nd_dentry_off);

		if (fgp_zwc_ptr_ok(base)) {
			struct fgp_hide_base hb;
			unsigned int count;
			int k;

			count = fgp_hide_collect_base(base,
						      layout.dentry_parent_off,
						      &hb);
			for (k = (int)count - 1; k >= 0; k--) {
				const char *raw = hb.lens[k] ?
					hb.bytes + hb.offs[k] : NULL;

				fgp_hide_push(&st, raw, hb.lens[k],
					      hb.kinds[k], caller_appid);
			}
		}
	}

	fgp_hide_parse_str(&st, name, len, caller_appid, !suspicious);
	return st.blocked || st.overflow;
}

static bool fgp_zwc_should_block(const char *name, void *nd)
{
	struct fgp_zwc_parse st;
	struct fgp_zwc_layout layout = { 0 };
	unsigned int len;
	bool suspicious = false;
	bool ended = false;
	bool use_base = false;
	bool ruled, path_dots = false;
	int caller_appid;

	if (unlikely(!name || IS_ERR(name)))
		return false;
	caller_appid = fgp_zwc_caller_appid();
	if (!fgp_zwc_appid_untrusted(caller_appid))
		return false;

	ruled = fgp_policy_caller_has_rules((unsigned int)caller_appid);
	if (unlikely(ruled)) {
		unsigned int comp_start = 0;

		for (len = 0; len < FGP_ZWC_PATH_MAX; len++) {
			unsigned char c = (unsigned char)name[len];

			if (!c) {
				ended = true;
				break;
			}
			if (c < 0x20 || c > 0x7e)
				suspicious = true;
			if (c == '/') {
				unsigned int clen = len - comp_start;

				if ((clen == 1 && name[comp_start] == '.') ||
				    (clen == 2 && name[comp_start] == '.' &&
				     name[comp_start + 1] == '.'))
					path_dots = true;
				comp_start = len + 1;
			}
		}
		if (ended) {
			unsigned int clen = len - comp_start;

			if ((clen == 1 && name[comp_start] == '.') ||
			    (clen == 2 && name[comp_start] == '.' &&
			     name[comp_start + 1] == '.'))
				path_dots = true;
		}
	} else {
		for (len = 0; len < FGP_ZWC_PATH_MAX; len++) {
			unsigned char c = (unsigned char)name[len];

			if (!c) {
				ended = true;
				break;
			}
			if (c < 0x20 || c > 0x7e)
				suspicious = true;
		}
	}
	if (fgp_zwc_should_hide_pkg(name, nd, caller_appid, len, ended,
				    suspicious, path_dots, ruled))
		return true;
	if (!suspicious)
		return false;
	if (!ended)
		return true;

	st.n = 0;
	st.overflow = false;
	st.blocked = false;

	if (fgp_zwc_layout_snapshot(&layout) && nd && fgp_zwc_ptr_ok(nd)) {
		use_base = name[0] != '/';
		if (!use_base) {
			unsigned int flags =
				fgp_zwc_read_u32(nd, layout.nd_flags_off);

			if (flags & LOOKUP_IN_ROOT)
				use_base = true;
		}
		if (use_base) {
			struct dentry *base = (struct dentry *)
				fgp_zwc_read_ptr(nd, layout.nd_dentry_off);

			if (fgp_zwc_ptr_ok(base)) {
				unsigned char rev[FGP_ZWC_MAX_BASE];
				bool base_overflow = false;
				unsigned int count;
				int k;

				count = fgp_zwc_collect_base(base,
							     layout.dentry_parent_off,
							     rev,
							     FGP_ZWC_MAX_BASE,
							     &base_overflow);
				if (base_overflow)
					st.overflow = true;
				for (k = (int)count - 1; k >= 0; k--)
					fgp_zwc_push(&st, rev[k]);
			}
		}
	}

	fgp_zwc_parse_str(&st, name, len);
	if (st.overflow || st.blocked)
		return true;
	return fgp_zwc_seq_blocked(&st);
}

/*
 * Raw branch hooked wrapper around link_path_walk().  The native entry is
 * resolved at init and called through a __nocfi pointer, so the hook never
 * needs a module->kernel self-patch (which can be out of BL range when the
 * module is loaded far from the kernel image).
 */
FGP_ZWC_KEEP_SYMBOL __nocfi int fgp_hook_link_path_walk(const char *name,
							void *nd)
{
	int ret;

	if (unlikely(fgp_zwc_should_block(name, nd))) {
		asm volatile("" ::: "memory");
		return -ENOENT;
	}
	ret = READ_ONCE(fgp_zwc_link_path_walk_fn)(name, nd);
	asm volatile("" : "+r"(ret));
	return ret;
}

static noinline __nocfi int fgp_zwc_kp_stub(const char *name, void *nd)
{
	(void)name;
	(void)nd;
	return -ENOENT;
}

static int fgp_zwc_kp_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
	const char *name = (const char *)regs->regs[0];
	void *nd = (void *)regs->regs[1];

	(void)p;
	if (fgp_zwc_should_block(name, nd)) {
		regs->pc = (unsigned long)fgp_zwc_kp_stub;
#ifdef PSR_BTYPE_MASK
		regs->pstate &= ~PSR_BTYPE_MASK;
#endif
		return 1;
	}
	return 0;
}

static int fgp_zwc_kprobe_init(uintptr_t addr)
{
	struct kprobe *kp;
	int ret;

	kp = kzalloc(sizeof(*kp), GFP_KERNEL);
	if (!kp)
		return -ENOMEM;
	kp->pre_handler = fgp_zwc_kp_pre_handler;
	kp->addr = (kprobe_opcode_t *)addr;
	ret = register_kprobe(kp);
	if (ret == -EINVAL) {
		u32 insn;

		if (!copy_from_kernel_nofault(&insn, (const void *)addr,
					      sizeof(insn)) &&
		    insn == FGP_HINT_BTI_C) {
			kp->addr = (kprobe_opcode_t *)(addr + 4);
			ret = register_kprobe(kp);
		}
	}
	if (ret) {
		kfree(kp);
		return ret;
	}
	fgp_zwc_kp = kp;
	return 0;
}

/*
 * link_path_walk() is only called from these functions in fs/namei.c.  The
 * extra names cover ThinLTO moving an inlined inner helper into its caller.
 */
static const char *const fgp_zwc_callers[] = {
	"path_lookupat",
	"path_parentat",
	"path_openat",
	"filename_lookup",
	"filename_parentat",
	"__filename_parentat",
	"do_filp_open",
	"do_tmpfile",
	"do_o_path",
};

static int fgp_zwc_init(void)
{
	struct fgp_sym_info sym;
	uintptr_t hook_p;
	unsigned int i;
	int ret;

	ret = fgp_resolve_symbol("link_path_walk", &sym);
	if (ret) {
		pr_warn("zwc: link_path_walk unresolved (%d)\n", ret);
		return ret;
	}

	fgp_zwc_take_name_fn = (typeof(fgp_zwc_take_name_fn))
		kallsyms_lookup_name("take_dentry_name_snapshot");
	fgp_zwc_release_name_fn = (typeof(fgp_zwc_release_name_fn))
		kallsyms_lookup_name("release_dentry_name_snapshot");
	if (!fgp_zwc_take_name_fn || !fgp_zwc_release_name_fn)
		pr_warn("zwc: dentry name snapshot unavailable; relative base checks disabled\n");

	hook_p = kernel_function_lookup(fgp_hook_link_path_walk);
	if (!hook_p)
		return -ENOENT;

	/* Install the fallback before the hook can fire any lookups. */
	fgp_zwc_use_natural_layout();

	WRITE_ONCE(fgp_zwc_link_path_walk_fn,
		   (typeof(fgp_zwc_link_path_walk_fn))sym.addr);
	smp_wmb();

	fgp_raw_plan_init(&raw_zwc_plan, sym.addr,
			  fgp_lookup_cfi_jt("link_path_walk", sym.addr),
			  hook_p);
	for (i = 0; i < ARRAY_SIZE(fgp_zwc_callers); i++) {
		unsigned int sites = 0;

		ret = fgp_raw_plan_add_caller(&raw_zwc_plan,
					      fgp_zwc_callers[i], &sites);
		if (ret == -ENOENT)
			continue;
		if (ret) {
			pr_warn("zwc: scanning %s failed: %d; trying kprobe fallback\n",
				fgp_zwc_callers[i], ret);
			fgp_raw_plan_destroy(&raw_zwc_plan);
			goto kprobe_fallback;
		}
	}
	if (!raw_zwc_plan.site_count) {
		fgp_raw_plan_destroy(&raw_zwc_plan);
		goto kprobe_fallback;
	}

	ret = fgp_raw_plan_commit(&raw_zwc_plan);
	if (ret) {
		pr_warn("zwc: raw patch failed: %d; trying kprobe fallback\n",
			ret);
		fgp_raw_plan_destroy(&raw_zwc_plan);
		goto kprobe_fallback;
	}

	pr_info("zwc: raw link_path_walk hook active (%u site(s)%s)\n",
		raw_zwc_plan.site_count,
		raw_zwc_plan.island_present ? ", near-island veneer" : "");
	return 0;

kprobe_fallback:
	/* Raw branch hook unavailable: fall back to a kprobe on the function. */
	ret = fgp_zwc_kprobe_init(sym.addr);
	if (ret) {
		pr_err("zwc: kprobe fallback failed: %d\n", ret);
		return ret;
	}
	pr_warn("zwc: kprobe fallback active (higher per-lookup cost)\n");
	return 0;
}

static void fgp_zwc_exit(void)
{
	int ret;

	if (raw_zwc_plan.site_count) {
		ret = fgp_raw_plan_restore(&raw_zwc_plan);
		if (ret)
			pr_err("zwc: hook restore incomplete: %d\n", ret);
	}
	fgp_raw_plan_destroy(&raw_zwc_plan);
	if (fgp_zwc_kp) {
		unregister_kprobe(fgp_zwc_kp);
		synchronize_rcu();
		kfree(fgp_zwc_kp);
		fgp_zwc_kp = NULL;
	}
}
