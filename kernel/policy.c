// SPDX-License-Identifier: GPL-2.0-only
/* Modified by chenen-droid, 2026 (fgetpriority-next fork). */
/*
 * HMA-OSS driven policy table for fgetpriority.
 *
 * Userspace resolves HMA-OSS's hidden-app rules into a sorted list of
 * (caller appId, target appId) pairs and uploads it over generic netlink.
 * Lookups are read-only and fail open when no policy is present.
 */
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/mm.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/version.h>
#include <net/genetlink.h>

#include "fgp_policy_uapi.h"
#include "zwc.h"

struct fgp_pair {
	unsigned int caller;
	unsigned int target;
};

#define FGP_CALLER_BITMAP_WORDS \
	((FGP_APP_UID_MAX - FGP_APP_UID_MIN + 1u + 63u) / 64u)

struct fgp_policy {
	unsigned int count;
	u64 callers[FGP_CALLER_BITMAP_WORDS];
	struct fgp_pair pairs[];
};

struct fgp_name_entry {
	unsigned int appid;
	unsigned short off;
	unsigned short len;
	unsigned short flags;
};

/*
 * Name table layout inside one kvzalloc allocation:
 *   struct fgp_names | entries[count] | buckets[hash_cap] | strings
 * buckets is an open-addressed table sized to a power of two >= 2 * count
 * and stores entry index + 1 (0 is empty).  Hash keys use case-folded
 * 64-bit FNV-1a; both lookups probe with the folded hash and then compare
 * bytes exactly, so collisions can only add probes, never false matches.
 */
struct fgp_names {
	unsigned int count;
	unsigned int strings_len;
	unsigned int hash_cap;
	unsigned int reserved;
};

#define FGP_APP_UID_SPAN (FGP_APP_UID_MAX - FGP_APP_UID_MIN + 1u)
#define FGP_STATS_HAS_APP	1u
#define FGP_STATS_HAS_DATA	2u

static inline struct fgp_name_entry *fgp_names_entries(struct fgp_names *names)
{
	return (struct fgp_name_entry *)(names + 1);
}

static inline unsigned int *fgp_names_buckets(struct fgp_names *names)
{
	return (unsigned int *)(fgp_names_entries(names) + names->count);
}

static inline const char *fgp_names_strings(const struct fgp_names *names)
{
	const struct fgp_name_entry *entries =
		(const struct fgp_name_entry *)(names + 1);
	const unsigned int *buckets =
		(const unsigned int *)(entries + names->count);

	return (const char *)(buckets + names->hash_cap);
}

static u64 fgp_name_hash_ci(const char *name, unsigned int len)
{
	u64 hash = 0xcbf29ce484222325ULL;
	unsigned int i;

	for (i = 0; i < len; i++) {
		unsigned char c = (unsigned char)name[i];

		if (c >= 'A' && c <= 'Z')
			c += 'a' - 'A';
		hash ^= c;
		hash *= 0x100000001b3ULL;
	}
	return hash;
}

/*
 * Per-caller hidden package counts derived from the active policy pairs and
 * the name table flags.  stat_guard.c subtracts these from the metadata of
 * the /data/app and /data/user/0 parent directories so a ruled caller sees
 * values as if its hidden packages had no directories there.
 */
struct fgp_caller_stat {
	unsigned int caller;
	unsigned int app_hidden;
	unsigned int data_hidden;
};

struct fgp_stats {
	unsigned int count;
	struct fgp_caller_stat recs[];
};

static struct fgp_policy __rcu *fgp_active_policy;
static struct fgp_names __rcu *fgp_active_names;
static struct fgp_stats __rcu *fgp_active_stats;
/*
 * Lock-free superset of appIds that currently have at least one rule.
 * Publishers OR new bits before RCU-publishing the policy and only narrow the
 * bitmap after synchronize_rcu(), so the hot path may read it without RCU and
 * can only see false positives, never miss an active caller.
 */
static u64 fgp_uid_callers[FGP_CALLER_BITMAP_WORDS];
static DEFINE_MUTEX(fgp_policy_lock);
static void *fgp_staging;
static unsigned int fgp_staging_total;
static unsigned int fgp_staging_len;
static bool fgp_staging_active;
static unsigned long long fgp_generation;

static __always_inline bool fgp_policy_caller_has_rules(unsigned int appid)
{
	unsigned int idx;

	if (appid < FGP_APP_UID_MIN || appid > FGP_APP_UID_MAX)
		return false;
	idx = appid - FGP_APP_UID_MIN;
	return ((READ_ONCE(fgp_uid_callers[idx >> 6]) >> (idx & 63)) & 1u) != 0;
}

static bool fgp_policy_should_hide(unsigned int caller, unsigned int target)
{
	struct fgp_policy *policy;
	unsigned int lo = 0, hi = 0, count = 0, idx = 0, found = 0;
	unsigned int steps = 0, step;

	rcu_read_lock();
	policy = rcu_dereference(fgp_active_policy);
	if (policy) {
		hi = policy->count;
		count = hi;
	}

	/*
	 * Fixed-step lower-bound search: the loop count depends only on the
	 * table size, not on any comparison result.  Once the window collapses
	 * (lo == hi) further steps are masked no-ops, so every target UID
	 * executes the same number of loads/comparisons (honeypot B14).
	 */
	while ((1u << steps) <= count && steps < 31)
		steps++;

	if (count) {
		for (step = 0; step < steps; step++) {
			unsigned int active = (unsigned int)(lo < hi);
			unsigned int mid = lo + (hi - lo) / 2;
			unsigned int safe_mid = fgp_select_u32(mid, count - 1,
							       (unsigned int)(mid < count));
			const struct fgp_pair *pair =
				&policy->pairs[safe_mid];
			unsigned int less =
				(unsigned int)(pair->caller < caller) |
				((unsigned int)(pair->caller == caller) &
				 (unsigned int)(pair->target < target));

			lo = fgp_select_u32(fgp_select_u32(mid + 1, lo, less),
					    lo, active);
			hi = fgp_select_u32(fgp_select_u32(hi, mid, less),
					    hi, active);
		}

		{
			unsigned int valid = (unsigned int)(lo < count);
			const struct fgp_pair *hit;

			idx = fgp_select_u32(lo, 0, valid);
			hit = &policy->pairs[idx];
			found = valid &
				(unsigned int)(hit->caller == caller) &
				(unsigned int)(hit->target == target);
		}
	}
	rcu_read_unlock();
	return found != 0;
}

static struct fgp_stats *fgp_stats_compute(struct fgp_policy *policy,
					   struct fgp_names *names)
{
	struct fgp_stats *stats;
	struct fgp_name_entry *entries = NULL;
	unsigned char *flags_by_appid = NULL;
	unsigned int i, callers = 0, idx = 0;

	if (!policy || !policy->count)
		return NULL;
	for (i = 0; i < policy->count; i++) {
		if (!i || policy->pairs[i].caller != policy->pairs[i - 1].caller)
			callers++;
	}
	if (!callers)
		return NULL;
	stats = kvzalloc(sizeof(*stats) + callers * sizeof(stats->recs[0]),
			 GFP_KERNEL);
	if (!stats)
		return NULL;
	if (names && names->count) {
		entries = fgp_names_entries(names);
		flags_by_appid = kvzalloc(FGP_APP_UID_SPAN, GFP_KERNEL);
		if (flags_by_appid) {
			for (i = 0; i < names->count; i++) {
				const struct fgp_name_entry *ent = &entries[i];
				unsigned int off;
				unsigned char flags = 0;

				if (ent->appid < FGP_APP_UID_MIN ||
				    ent->appid > FGP_APP_UID_MAX)
					continue;
				off = ent->appid - FGP_APP_UID_MIN;
				if (ent->flags & FGP_NAME_FLAG_APP_DIR)
					flags |= FGP_STATS_HAS_APP;
				if (ent->flags & FGP_NAME_FLAG_DATA_DIR)
					flags |= FGP_STATS_HAS_DATA;
				flags_by_appid[off] |= flags;
			}
		}
	}
	stats->count = callers;
	for (i = 0; i < policy->count; i++) {
		unsigned int caller = policy->pairs[i].caller;
		unsigned int target = policy->pairs[i].target;
		struct fgp_caller_stat *rec;
		unsigned char flags = 0;

		if (!i || caller != policy->pairs[i - 1].caller) {
			rec = &stats->recs[idx++];
			rec->caller = caller;
		} else {
			rec = &stats->recs[idx - 1];
		}
		/*
		 * Pairs are unique per (caller, target), so a shared appId with
		 * several package names is still counted at most once per caller.
		 */
		if (flags_by_appid) {
			if (target >= FGP_APP_UID_MIN &&
			    target <= FGP_APP_UID_MAX)
				flags = flags_by_appid[target - FGP_APP_UID_MIN];
		} else if (entries) {
			unsigned int j;

			for (j = 0; j < names->count; j++) {
				if (entries[j].appid != target)
					continue;
				if (entries[j].flags & FGP_NAME_FLAG_APP_DIR)
					flags |= FGP_STATS_HAS_APP;
				if (entries[j].flags & FGP_NAME_FLAG_DATA_DIR)
					flags |= FGP_STATS_HAS_DATA;
				if (flags == (FGP_STATS_HAS_APP |
					      FGP_STATS_HAS_DATA))
					break;
			}
		}
		if (flags & FGP_STATS_HAS_APP)
			rec->app_hidden++;
		if (flags & FGP_STATS_HAS_DATA)
			rec->data_hidden++;
	}
	kvfree(flags_by_appid);
	/* Compact away callers that would hide nothing. */
	{
		unsigned int out = 0;

		for (i = 0; i < stats->count; i++) {
			if (stats->recs[i].app_hidden ||
			    stats->recs[i].data_hidden)
				stats->recs[out++] = stats->recs[i];
		}
		stats->count = out;
	}
	if (!stats->count) {
		kvfree(stats);
		return NULL;
	}
	return stats;
}

static void fgp_stats_swap_locked(struct fgp_policy *policy,
				  struct fgp_names *names,
				  struct fgp_stats **old_out)
{
	struct fgp_stats *new_stats = fgp_stats_compute(policy, names);

	*old_out = rcu_access_pointer(fgp_active_stats);
	rcu_assign_pointer(fgp_active_stats, new_stats);
}

static bool fgp_policy_caller_stats(unsigned int caller,
				    unsigned int *app_hidden,
				    unsigned int *data_hidden)
{
	struct fgp_stats *stats;
	unsigned int lo = 0, hi = 0;
	bool found = false;

	rcu_read_lock();
	stats = rcu_dereference(fgp_active_stats);
	if (stats) {
		hi = stats->count;
		while (lo < hi) {
			unsigned int mid = lo + (hi - lo) / 2;

			if (stats->recs[mid].caller < caller)
				lo = mid + 1;
			else
				hi = mid;
		}
		if (lo < stats->count && stats->recs[lo].caller == caller) {
			*app_hidden = stats->recs[lo].app_hidden;
			*data_hidden = stats->recs[lo].data_hidden;
			found = true;
		}
	}
	rcu_read_unlock();
	return found;
}

/*
 * Package name lookup.  Both variants probe the case-folded hash table
 * without locking or allocating (rcu_read_lock only) and confirm every hit
 * with an exact byte comparison.
 */
static unsigned int fgp_policy_appid_by_name_lookup(const char *name,
						    unsigned int len,
						    bool fold_case)
{
	struct fgp_names *names;
	const struct fgp_name_entry *entries;
	const unsigned int *buckets;
	const char *strings;
	unsigned int appid = 0;
	unsigned int slot, probes, mask;
	u64 hash;

	if (!name || !len || len > FGP_NAME_MAX_LEN)
		return 0;

	rcu_read_lock();
	names = rcu_dereference(fgp_active_names);
	if (!names || !names->hash_cap) {
		rcu_read_unlock();
		return 0;
	}
	entries = (const struct fgp_name_entry *)(names + 1);
	buckets = (const unsigned int *)(entries + names->count);
	strings = (const char *)(buckets + names->hash_cap);
	mask = names->hash_cap - 1u;
	hash = fgp_name_hash_ci(name, len);
	slot = (unsigned int)hash & mask;
	for (probes = 0; probes < names->hash_cap; probes++) {
		unsigned int bucket = buckets[slot];
		const struct fgp_name_entry *ent;

		if (!bucket)
			break;
		ent = &entries[bucket - 1u];
		if (ent->len == len) {
			const char *cand = strings + ent->off;
			unsigned int j;

			for (j = 0; j < len; j++) {
				char a = cand[j];
				char b = name[j];

				if (fold_case) {
					if (a >= 'A' && a <= 'Z')
						a += 'a' - 'A';
					if (b >= 'A' && b <= 'Z')
						b += 'a' - 'A';
				}
				if (a != b)
					break;
			}
			if (j == len) {
				appid = ent->appid;
				break;
			}
		}
		slot = (slot + 1u) & mask;
	}
	rcu_read_unlock();
	return appid;
}

static unsigned int fgp_policy_appid_by_name(const char *name,
					     unsigned int len)
{
	return fgp_policy_appid_by_name_lookup(name, len, false);
}

/*
 * Case-insensitive package name lookup for storage path components.  Shared
 * storage is commonly case-insensitive and Android package names are ASCII.
 */
static unsigned int fgp_policy_appid_by_name_ci(const char *name,
						unsigned int len)
{
	return fgp_policy_appid_by_name_lookup(name, len, true);
}

static int fgp_genl_version_ok(struct genl_info *info)
{
	return info->genlhdr->version == FGP_GENL_VERSION ? 0 :
							    -EPROTONOSUPPORT;
}

static const void *fgp_blob(struct genl_info *info, unsigned int *len)
{
	const struct nlattr *attr = info->attrs[FGP_ATTR_BLOB];

	if (!attr)
		return NULL;
	*len = nla_len(attr);
	return nla_data(attr);
}

static int fgp_cmd_reset(struct sk_buff *skb, struct genl_info *info)
{
	const struct fgp_reset *req;
	const void *blob;
	unsigned int len;
	int ret = 0;

	if (fgp_genl_version_ok(info))
		return -EPROTONOSUPPORT;
	blob = fgp_blob(info, &len);
	if (!blob || len != sizeof(*req))
		return -EINVAL;
	req = blob;
	if ((req->bytes & 7u) || req->bytes > FGP_POLICY_MAX_BYTES)
		return -EINVAL;

	mutex_lock(&fgp_policy_lock);
	vfree(fgp_staging);
	fgp_staging = NULL;
	fgp_staging_total = req->bytes;
	fgp_staging_len = 0;
	fgp_staging_active = true;
	if (req->bytes) {
		fgp_staging = vzalloc(req->bytes);
		if (!fgp_staging) {
			fgp_staging_total = 0;
			fgp_staging_active = false;
			ret = -ENOMEM;
		}
	}
	mutex_unlock(&fgp_policy_lock);
	return ret;
}

static int fgp_cmd_chunk(struct sk_buff *skb, struct genl_info *info)
{
	const struct fgp_chunk_hdr *hdr;
	const void *blob;
	const unsigned char *data;
	unsigned int len, bytes;
	int ret = 0;

	if (fgp_genl_version_ok(info))
		return -EPROTONOSUPPORT;
	blob = fgp_blob(info, &len);
	if (!blob || len < sizeof(*hdr))
		return -EINVAL;
	hdr = blob;
	data = (const unsigned char *)blob + sizeof(*hdr);
	bytes = len - sizeof(*hdr);
	if ((bytes & 7u) || hdr->len != bytes)
		return -EINVAL;

	mutex_lock(&fgp_policy_lock);
	if (!fgp_staging_active || hdr->offset != fgp_staging_len ||
	    bytes > fgp_staging_total - fgp_staging_len) {
		ret = -EINVAL;
		goto out;
	}
	if (bytes && !fgp_staging) {
		ret = -EINVAL;
		goto out;
	}
	memcpy((unsigned char *)fgp_staging + hdr->offset, data, bytes);
	fgp_staging_len += bytes;
out:
	mutex_unlock(&fgp_policy_lock);
	return ret;
}

static int fgp_cmd_commit(struct sk_buff *skb, struct genl_info *info)
{
	struct fgp_policy *old, *new_policy = NULL;
	struct fgp_names *names;
	struct fgp_stats *old_stats;
	unsigned int i, w, applied_count = 0;

	if (fgp_genl_version_ok(info))
		return -EPROTONOSUPPORT;
	if (!READ_ONCE(fgp_hooks_armed))
		return -EINVAL;

	mutex_lock(&fgp_policy_lock);
	if (!fgp_staging_active || fgp_staging_len != fgp_staging_total) {
		mutex_unlock(&fgp_policy_lock);
		return -EINVAL;
	}
	fgp_staging_active = false;

	if (fgp_staging_total) {
		unsigned int count = fgp_staging_total / sizeof(struct fgp_pair);
		const struct fgp_pair *src = fgp_staging;

		for (i = 0; i < count; i++) {
			if (src[i].caller < FGP_APP_UID_MIN ||
			    src[i].caller > FGP_APP_UID_MAX ||
			    src[i].target < FGP_APP_UID_MIN ||
			    src[i].target > FGP_APP_UID_MAX) {
				mutex_unlock(&fgp_policy_lock);
				return -EINVAL;
			}
			if (i && (src[i].caller < src[i - 1].caller ||
				  (src[i].caller == src[i - 1].caller &&
				   src[i].target <= src[i - 1].target))) {
				mutex_unlock(&fgp_policy_lock);
				return -EINVAL;
			}
		}

		new_policy = kvzalloc(sizeof(*new_policy) + fgp_staging_total,
				     GFP_KERNEL);
		if (!new_policy) {
			mutex_unlock(&fgp_policy_lock);
			return -ENOMEM;
		}
		new_policy->count = count;
		memcpy(new_policy->pairs, src, fgp_staging_total);
		for (i = 0; i < count; i++) {
			unsigned int bit = src[i].caller - FGP_APP_UID_MIN;

			new_policy->callers[bit >> 6] |= 1ULL << (bit & 63);
		}
		applied_count = count;
	}

	/* Publish new caller bits before the policy becomes visible. */
	for (w = 0; w < FGP_CALLER_BITMAP_WORDS; w++) {
		u64 bits = new_policy ? new_policy->callers[w] : 0;

		WRITE_ONCE(fgp_uid_callers[w],
			   READ_ONCE(fgp_uid_callers[w]) | bits);
	}
	smp_wmb();

	old = rcu_access_pointer(fgp_active_policy);
	rcu_assign_pointer(fgp_active_policy, new_policy);
	fgp_generation++;
	names = rcu_dereference_protected(fgp_active_names, 1);
	fgp_stats_swap_locked(new_policy, names, &old_stats);

	/* Keep the union visible until old-policy readers have drained. */
	if (old || old_stats) {
		synchronize_rcu();
		kvfree(old);
		kvfree(old_stats);
	}
	for (w = 0; w < FGP_CALLER_BITMAP_WORDS; w++)
		WRITE_ONCE(fgp_uid_callers[w],
			   new_policy ? new_policy->callers[w] : 0);
	mutex_unlock(&fgp_policy_lock);

	pr_debug("fgp policy applied: %u pair(s)\n", applied_count);
	return 0;
}

static struct genl_family fgp_genl_family;

static int fgp_cmd_get_state(struct sk_buff *skb, struct genl_info *info)
{
	struct fgp_state state;
	struct fgp_policy *policy;
	struct sk_buff *reply;
	void *hdr;

	if (fgp_genl_version_ok(info))
		return -EPROTONOSUPPORT;

	mutex_lock(&fgp_policy_lock);
	policy = rcu_access_pointer(fgp_active_policy);
	state.generation = fgp_generation;
	state.count = policy ? policy->count : 0;
	state.reserved = fgp_zwc_state() | fgp_abi_state_flags();
	state.version_code = FGP_MODULE_VERSION_CODE;
	state.state_version = FGP_STATE_VERSION;
	mutex_unlock(&fgp_policy_lock);

	reply = genlmsg_new(nla_total_size(sizeof(state)), GFP_KERNEL);
	if (!reply)
		return -ENOMEM;
	hdr = genlmsg_put_reply(reply, info, &fgp_genl_family, 0,
				FGP_CMD_GET_STATE);
	if (!hdr) {
		nlmsg_free(reply);
		return -EMSGSIZE;
	}
	if (nla_put(reply, FGP_ATTR_STATE, sizeof(state), &state)) {
		nlmsg_free(reply);
		return -EMSGSIZE;
	}
	genlmsg_end(reply, hdr);
	return genlmsg_reply(reply, info);
}

static bool fgp_package_name_valid(const char *name, unsigned int len)
{
	unsigned int i;

	if (!len || len > FGP_NAME_MAX_LEN)
		return false;
	for (i = 0; i < len; i++) {
		char c = name[i];

		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		    (c >= '0' && c <= '9') || c == '.' || c == '_' ||
		    c == '-')
			continue;
		return false;
	}
	return true;
}

static int fgp_cmd_set_names(struct sk_buff *skb, struct genl_info *info)
{
	const void *blob;
	struct fgp_names *new_names = NULL;
	struct fgp_names *old;
	struct fgp_policy *policy;
	struct fgp_stats *old_stats;
	unsigned int len, off = 0, count = 0, strings_len = 0, i = 0;
	char *strings;
	size_t bytes;

	if (fgp_genl_version_ok(info))
		return -EPROTONOSUPPORT;
	blob = fgp_blob(info, &len);
	if (!blob || len > FGP_NAMES_MAX_BYTES)
		return -EINVAL;

	while (off < len) {
		struct fgp_name_rec rec;

		if (len - off < sizeof(rec))
			return -EINVAL;
		memcpy(&rec, blob + off, sizeof(rec));
		off += sizeof(rec);
		if (!rec.name_len || rec.name_len > FGP_NAME_MAX_LEN ||
		    len - off < rec.name_len)
			return -EINVAL;
		if (rec.appid < FGP_APP_UID_MIN || rec.appid > FGP_APP_UID_MAX)
			return -EINVAL;
		if (!fgp_package_name_valid(blob + off, rec.name_len))
			return -EINVAL;
		off += rec.name_len;
		strings_len += rec.name_len;
		count++;
	}

	if (count) {
		struct fgp_name_entry *entries;
		unsigned int *buckets;
		unsigned int cap = 2;

		while (cap < count * 2u)
			cap <<= 1;
		bytes = sizeof(*new_names) +
			(size_t)count * sizeof(struct fgp_name_entry) +
			(size_t)cap * sizeof(unsigned int) + strings_len;
		new_names = kvzalloc(bytes, GFP_KERNEL);
		if (!new_names)
			return -ENOMEM;
		new_names->count = count;
		new_names->strings_len = strings_len;
		new_names->hash_cap = cap;
		entries = fgp_names_entries(new_names);
		buckets = fgp_names_buckets(new_names);
		strings = (char *)fgp_names_strings(new_names);

		off = 0;
		strings_len = 0;
		while (off < len && i < count) {
			struct fgp_name_rec rec;

			memcpy(&rec, blob + off, sizeof(rec));
			off += sizeof(rec);
			memcpy(strings + strings_len, blob + off, rec.name_len);
			entries[i].appid = rec.appid;
			entries[i].off = strings_len;
			entries[i].len = rec.name_len;
			entries[i].flags =
				rec.flags &
				(FGP_NAME_FLAG_APP_DIR | FGP_NAME_FLAG_DATA_DIR);
			off += rec.name_len;
			strings_len += rec.name_len;
			i++;
		}
		for (i = 0; i < count; i++) {
			u64 hash = fgp_name_hash_ci(strings + entries[i].off,
						    entries[i].len);
			unsigned int slot = (unsigned int)hash & (cap - 1u);

			while (buckets[slot])
				slot = (slot + 1u) & (cap - 1u);
			buckets[slot] = i + 1u;
		}
	}

	mutex_lock(&fgp_policy_lock);
	old = rcu_access_pointer(fgp_active_names);
	rcu_assign_pointer(fgp_active_names, new_names);
	policy = rcu_dereference_protected(fgp_active_policy, 1);
	fgp_stats_swap_locked(policy, new_names, &old_stats);
	mutex_unlock(&fgp_policy_lock);

	if (old || old_stats) {
		synchronize_rcu();
		kvfree(old);
		kvfree(old_stats);
	}
	return 0;
}

static int fgp_cmd_set_layout(struct sk_buff *skb, struct genl_info *info)
{
	const struct nlattr *attr;
	struct fgp_layout layout;
	unsigned int len;

	if (fgp_genl_version_ok(info))
		return -EPROTONOSUPPORT;
	attr = info->attrs[FGP_ATTR_LAYOUT];
	if (!attr)
		return -EINVAL;
	len = nla_len(attr);
	if (len < FGP_LAYOUT_V1_BYTES || len > sizeof(layout))
		return -EINVAL;
	memset(&layout, 0, sizeof(layout));
	memcpy(&layout, nla_data(attr), len);
	/* Version 2 and later carry the appended fields; reject truncation. */
	if (layout.version > 1u && len < sizeof(layout))
		return -EINVAL;
	return fgp_zwc_set_layout(&layout);
}

static int fgp_cmd_set_abi(struct sk_buff *skb, struct genl_info *info)
{
	const struct nlattr *attr;
	struct fgp_abi abi;
	unsigned int len;

	if (fgp_genl_version_ok(info))
		return -EPROTONOSUPPORT;
	attr = info->attrs[FGP_ATTR_ABI];
	if (!attr)
		return -EINVAL;
	len = nla_len(attr);
	if (len != sizeof(abi))
		return -EINVAL;
	memcpy(&abi, nla_data(attr), sizeof(abi));
	return fgp_apply_user_abi(&abi);
}

static const struct genl_ops fgp_genl_ops[] = {
	{ .cmd = FGP_CMD_RESET, .flags = GENL_ADMIN_PERM, .doit = fgp_cmd_reset },
	{ .cmd = FGP_CMD_CHUNK, .flags = GENL_ADMIN_PERM, .doit = fgp_cmd_chunk },
	{ .cmd = FGP_CMD_COMMIT, .flags = GENL_ADMIN_PERM, .doit = fgp_cmd_commit },
	{ .cmd = FGP_CMD_GET_STATE, .flags = GENL_ADMIN_PERM, .doit = fgp_cmd_get_state },
	{ .cmd = FGP_CMD_SET_NAMES, .flags = GENL_ADMIN_PERM, .doit = fgp_cmd_set_names },
	{ .cmd = FGP_CMD_SET_LAYOUT, .flags = GENL_ADMIN_PERM, .doit = fgp_cmd_set_layout },
	{ .cmd = FGP_CMD_SET_ABI, .flags = GENL_ADMIN_PERM, .doit = fgp_cmd_set_abi },
};

static struct genl_family fgp_genl_family = {
	.name = FGP_GENL_FAMILY_NAME,
	.version = FGP_GENL_VERSION,
	.maxattr = FGP_ATTR_MAX,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
	.resv_start_op = FGP_CMD_MAX + 1,
#endif
	.module = THIS_MODULE,
	.ops = fgp_genl_ops,
	.n_ops = ARRAY_SIZE(fgp_genl_ops),
};

static int fgp_policy_init(void)
{
	int ret = genl_register_family(&fgp_genl_family);

	if (ret)
		pr_err("fgp policy netlink init failed: %d\n", ret);
	else
		pr_debug("fgp policy netlink ready (%s)\n",
			FGP_GENL_FAMILY_NAME);
	return ret;
}

static void fgp_policy_exit(void)
{
	struct fgp_policy *old;
	struct fgp_names *old_names;
	struct fgp_stats *old_stats;
	unsigned int w;

	genl_unregister_family(&fgp_genl_family);

	mutex_lock(&fgp_policy_lock);
	old = rcu_access_pointer(fgp_active_policy);
	RCU_INIT_POINTER(fgp_active_policy, NULL);
	old_names = rcu_access_pointer(fgp_active_names);
	RCU_INIT_POINTER(fgp_active_names, NULL);
	old_stats = rcu_access_pointer(fgp_active_stats);
	RCU_INIT_POINTER(fgp_active_stats, NULL);
	vfree(fgp_staging);
	fgp_staging = NULL;
	fgp_staging_total = 0;
	fgp_staging_len = 0;
	fgp_staging_active = false;
	mutex_unlock(&fgp_policy_lock);

	if (old || old_names || old_stats) {
		synchronize_rcu();
		kvfree(old);
		kvfree(old_names);
		kvfree(old_stats);
	}
	for (w = 0; w < FGP_CALLER_BITMAP_WORDS; w++)
		WRITE_ONCE(fgp_uid_callers[w], 0);
}
