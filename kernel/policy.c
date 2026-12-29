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
};

struct fgp_names {
	unsigned int count;
	unsigned int strings_len;
	struct fgp_name_entry entries[];
};

static struct fgp_policy __rcu *fgp_active_policy;
static struct fgp_names __rcu *fgp_active_names;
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

static const char *fgp_names_strings(const struct fgp_names *names)
{
	return (const char *)(names->entries + names->count);
}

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

static unsigned int fgp_policy_appid_by_name(const char *name,
					     unsigned int len)
{
	struct fgp_names *names;
	const char *strings;
	unsigned int appid = 0;
	unsigned int i;

	if (!name || !len)
		return 0;

	rcu_read_lock();
	names = rcu_dereference(fgp_active_names);
	if (names) {
		strings = fgp_names_strings(names);
		for (i = 0; i < names->count; i++) {
			const struct fgp_name_entry *ent = &names->entries[i];

			if (ent->len == len &&
			    memcmp(strings + ent->off, name, len) == 0) {
				appid = ent->appid;
				break;
			}
		}
	}
	rcu_read_unlock();
	return appid;
}

/*
 * Case-insensitive package name lookup for storage path components.  Shared
 * storage is commonly case-insensitive and Android package names are ASCII.
 */
static unsigned int fgp_policy_appid_by_name_ci(const char *name,
						unsigned int len)
{
	struct fgp_names *names;
	const char *strings;
	unsigned int appid = 0;
	unsigned int i;

	if (!name || !len || len > FGP_NAME_MAX_LEN)
		return 0;

	rcu_read_lock();
	names = rcu_dereference(fgp_active_names);
	if (names) {
		strings = fgp_names_strings(names);
		for (i = 0; i < names->count; i++) {
			const struct fgp_name_entry *ent = &names->entries[i];
			unsigned int j;

			if (ent->len != len)
				continue;
			for (j = 0; j < len; j++) {
				char a = strings[ent->off + j];
				char b = name[j];

				if (a >= 'A' && a <= 'Z')
					a += 'a' - 'A';
				if (b >= 'A' && b <= 'Z')
					b += 'a' - 'A';
				if (a != b)
					break;
			}
			if (j == len) {
				appid = ent->appid;
				break;
			}
		}
	}
	rcu_read_unlock();
	return appid;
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
	unsigned int i, w, applied_count = 0;

	if (fgp_genl_version_ok(info))
		return -EPROTONOSUPPORT;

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

	/* Keep the union visible until old-policy readers have drained. */
	if (old) {
		synchronize_rcu();
		kvfree(old);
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
	state.reserved = fgp_zwc_state();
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
		bytes = sizeof(*new_names) +
			count * sizeof(struct fgp_name_entry) + strings_len;
		new_names = kvzalloc(bytes, GFP_KERNEL);
		if (!new_names)
			return -ENOMEM;
		new_names->count = count;
		new_names->strings_len = strings_len;
		strings = (char *)(new_names->entries + count);

		off = 0;
		strings_len = 0;
		while (off < len && i < count) {
			struct fgp_name_rec rec;

			memcpy(&rec, blob + off, sizeof(rec));
			off += sizeof(rec);
			memcpy(strings + strings_len, blob + off, rec.name_len);
			new_names->entries[i].appid = rec.appid;
			new_names->entries[i].off = strings_len;
			new_names->entries[i].len = rec.name_len;
			off += rec.name_len;
			strings_len += rec.name_len;
			i++;
		}
	}

	mutex_lock(&fgp_policy_lock);
	old = rcu_access_pointer(fgp_active_names);
	rcu_assign_pointer(fgp_active_names, new_names);
	mutex_unlock(&fgp_policy_lock);

	if (old) {
		synchronize_rcu();
		kvfree(old);
	}
	return 0;
}

static int fgp_cmd_set_layout(struct sk_buff *skb, struct genl_info *info)
{
	const struct nlattr *attr;
	struct fgp_layout layout;

	if (fgp_genl_version_ok(info))
		return -EPROTONOSUPPORT;
	attr = info->attrs[FGP_ATTR_LAYOUT];
	if (!attr || nla_len(attr) != sizeof(layout))
		return -EINVAL;
	memcpy(&layout, nla_data(attr), sizeof(layout));
	return fgp_zwc_set_layout(&layout);
}

static const struct genl_ops fgp_genl_ops[] = {
	{ .cmd = FGP_CMD_RESET, .flags = GENL_ADMIN_PERM, .doit = fgp_cmd_reset },
	{ .cmd = FGP_CMD_CHUNK, .flags = GENL_ADMIN_PERM, .doit = fgp_cmd_chunk },
	{ .cmd = FGP_CMD_COMMIT, .flags = GENL_ADMIN_PERM, .doit = fgp_cmd_commit },
	{ .cmd = FGP_CMD_GET_STATE, .flags = GENL_ADMIN_PERM, .doit = fgp_cmd_get_state },
	{ .cmd = FGP_CMD_SET_NAMES, .flags = GENL_ADMIN_PERM, .doit = fgp_cmd_set_names },
	{ .cmd = FGP_CMD_SET_LAYOUT, .flags = GENL_ADMIN_PERM, .doit = fgp_cmd_set_layout },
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
	unsigned int w;

	genl_unregister_family(&fgp_genl_family);

	mutex_lock(&fgp_policy_lock);
	old = rcu_access_pointer(fgp_active_policy);
	RCU_INIT_POINTER(fgp_active_policy, NULL);
	old_names = rcu_access_pointer(fgp_active_names);
	RCU_INIT_POINTER(fgp_active_names, NULL);
	vfree(fgp_staging);
	fgp_staging = NULL;
	fgp_staging_total = 0;
	fgp_staging_len = 0;
	fgp_staging_active = false;
	mutex_unlock(&fgp_policy_lock);

	if (old || old_names) {
		synchronize_rcu();
		kvfree(old);
		kvfree(old_names);
	}
	for (w = 0; w < FGP_CALLER_BITMAP_WORDS; w++)
		WRITE_ONCE(fgp_uid_callers[w], 0);
}
