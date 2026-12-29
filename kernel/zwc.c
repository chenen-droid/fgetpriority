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

#define FGP_ZWC_KIND_MASK	0x0fu
#define FGP_ZWC_SUSPICIOUS	0x80u
#define FGP_ZWC_KIND_OTHER	0u
#define FGP_ZWC_KIND_ANDROID	1u
#define FGP_ZWC_KIND_DATA	2u
#define FGP_ZWC_KIND_OBB	3u
#define FGP_ZWC_KIND_MEDIA	4u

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

/* Layout offsets come from BTF userspace, or natural layout if randstruct off. */
static unsigned int fgp_zwc_nd_dentry_off;
static unsigned int fgp_zwc_nd_flags_off;
static unsigned int fgp_zwc_dentry_parent_off;
static bool fgp_zwc_layout_ready;

static struct fgp_raw_plan raw_zwc_plan;
static struct kprobe *fgp_zwc_kp;
static int (*fgp_zwc_link_path_walk_fn)(const char *name, void *nd);
static void (*fgp_zwc_take_name_fn)(struct name_snapshot *snap,
				    struct dentry *dentry);
static void (*fgp_zwc_release_name_fn)(struct name_snapshot *snap);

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
	unsigned int mode;
	bool base_ready;

	if (READ_ONCE(raw_zwc_plan.published))
		mode = FGP_ZWC_MODE_RAW;
	else if (READ_ONCE(fgp_zwc_kp))
		mode = FGP_ZWC_MODE_KPROBE;
	else
		mode = FGP_ZWC_MODE_OFF;

	base_ready = READ_ONCE(fgp_zwc_layout_ready) &&
		     READ_ONCE(fgp_zwc_take_name_fn) &&
		     READ_ONCE(fgp_zwc_release_name_fn);
	return (mode << FGP_ZWC_MODE_SHIFT) |
	       (base_ready ? FGP_ZWC_LAYOUT_READY : 0u);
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

	if (READ_ONCE(fgp_zwc_layout_ready)) {
		if (READ_ONCE(fgp_zwc_nd_dentry_off) !=
			    layout->nameidata_dentry_off ||
		    READ_ONCE(fgp_zwc_nd_flags_off) !=
			    layout->nameidata_flags_off ||
		    READ_ONCE(fgp_zwc_dentry_parent_off) !=
			    layout->dentry_parent_off)
			return -EBUSY;
		return 0;
	}

	WRITE_ONCE(fgp_zwc_nd_dentry_off, layout->nameidata_dentry_off);
	WRITE_ONCE(fgp_zwc_nd_flags_off, layout->nameidata_flags_off);
	WRITE_ONCE(fgp_zwc_dentry_parent_off, layout->dentry_parent_off);
	smp_wmb();
	WRITE_ONCE(fgp_zwc_layout_ready, true);
	pr_info("zwc: layout ready (nd_dentry=%u nd_flags=%u d_parent=%u)\n",
		layout->nameidata_dentry_off, layout->nameidata_flags_off,
		layout->dentry_parent_off);
	return 0;
}

static void fgp_zwc_use_natural_layout(void)
{
#if !FGP_ZWC_RANDSTRUCT
	const struct fgp_layout layout = {
		.version = FGP_LAYOUT_VERSION,
		.nameidata_dentry_off = FGP_ZWC_NATURAL_ND_DENTRY_OFF,
		.nameidata_flags_off = FGP_ZWC_NATURAL_ND_FLAGS_OFF,
		.dentry_parent_off = FGP_ZWC_NATURAL_DENTRY_PARENT_OFF,
	};
	int ret;

	ret = fgp_zwc_set_layout(&layout);
	if (ret)
		pr_warn("zwc: natural layout fallback failed: %d\n", ret);
	else
		pr_info("zwc: natural layout ready (randstruct disabled)\n");
#endif
}

static inline bool fgp_zwc_untrusted(void)
{
	int appid = getpriority_normalize_appid((int)current_uid().val);

	return (appid >= MIN_APP_PROCESS_UID && appid <= MAX_APP_PROCESS_UID) ||
	       (appid >= MIN_ISOLATED_PROCESS_UID &&
		appid <= MAX_ISOLATED_PROCESS_UID);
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
		else if (n == 3 && memcmp(skel, "obb", 3) == 0)
			kind = FGP_ZWC_KIND_OBB;
		else if (n == 5 && memcmp(skel, "media", 5) == 0)
			kind = FGP_ZWC_KIND_MEDIA;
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
					 unsigned char *rev,
					 unsigned int max, bool *overflow)
{
	struct dentry *cur = dentry;
	unsigned int off = READ_ONCE(fgp_zwc_dentry_parent_off);
	unsigned int count = 0;
	unsigned int steps = 0;
	void (*take)(struct name_snapshot *, struct dentry *) =
		READ_ONCE(fgp_zwc_take_name_fn);
	void (*release)(struct name_snapshot *) =
		READ_ONCE(fgp_zwc_release_name_fn);

	if (!take || !release)
		return 0;

	rcu_read_lock();
	while (fgp_zwc_ptr_ok(cur) && steps < FGP_ZWC_BASE_STEPS) {
		struct name_snapshot snap;
		struct dentry *parent;

		steps++;
		take(&snap, cur);
		if (snap.name.name && snap.name.len &&
		    !(snap.name.len == 1 && snap.name.name[0] == '/')) {
			if (count >= max) {
				*overflow = true;
				release(&snap);
				break;
			}
			rev[count++] =
				fgp_zwc_classify(snap.name.name, snap.name.len);
		}
		release(&snap);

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
		for (j = i; j <= last; j++) {
			if (st->comps[j] & FGP_ZWC_SUSPICIOUS)
				return true;
		}
	}
	return false;
}

static bool fgp_zwc_should_block(const char *name, void *nd)
{
	struct fgp_zwc_parse st;
	unsigned int len;
	bool suspicious = false;
	bool ended = false;
	bool use_base = false;

	if (unlikely(!name || IS_ERR(name)))
		return false;
	if (!fgp_zwc_untrusted())
		return false;

	for (len = 0; len < FGP_ZWC_PATH_MAX; len++) {
		unsigned char c = (unsigned char)name[len];

		if (!c) {
			ended = true;
			break;
		}
		if (c < 0x20 || c > 0x7e)
			suspicious = true;
	}
	if (!suspicious)
		return false;
	if (!ended)
		return true;

	st.n = 0;
	st.overflow = false;
	st.blocked = false;

	if (READ_ONCE(fgp_zwc_layout_ready) && nd && fgp_zwc_ptr_ok(nd)) {
		unsigned int flags_off = READ_ONCE(fgp_zwc_nd_flags_off);

		use_base = name[0] != '/';
		if (!use_base) {
			unsigned int flags = fgp_zwc_read_u32(nd, flags_off);

			if (flags & LOOKUP_IN_ROOT)
				use_base = true;
		}
		if (use_base) {
			unsigned int dentry_off =
				READ_ONCE(fgp_zwc_nd_dentry_off);
			struct dentry *base = (struct dentry *)
				fgp_zwc_read_ptr(nd, dentry_off);

			if (fgp_zwc_ptr_ok(base)) {
				unsigned char rev[FGP_ZWC_MAX_BASE];
				bool base_overflow = false;
				unsigned int count;
				int k;

				count = fgp_zwc_collect_base(base, rev,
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
