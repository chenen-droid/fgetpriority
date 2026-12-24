// SPDX-License-Identifier: GPL-2.0-only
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

struct fgp_pair {
	unsigned int caller;
	unsigned int target;
};

struct fgp_policy {
	unsigned int count;
	struct fgp_pair pairs[];
};

static struct fgp_policy __rcu *fgp_active_policy;
static DEFINE_MUTEX(fgp_policy_lock);
static void *fgp_staging;
static unsigned int fgp_staging_total;
static unsigned int fgp_staging_len;
static bool fgp_staging_active;
static unsigned long long fgp_generation;

static bool fgp_policy_should_hide(unsigned int caller, unsigned int target)
{
	struct fgp_policy *policy;
	const struct fgp_pair *hit = NULL;
	unsigned int lo = 0, hi = 0, count;
	bool found;

	rcu_read_lock();
	policy = rcu_dereference(fgp_active_policy);
	if (policy)
		hi = policy->count;
	count = hi;

	/*
	 * Full lower-bound search: the number of iterations depends only on
	 * the table size, not on whether (caller, target) is present, so the
	 * lookup time does not reveal policy membership or the target range.
	 */
	while (lo < hi) {
		unsigned int mid = lo + (hi - lo) / 2;
		const struct fgp_pair *pair = &policy->pairs[mid];
		bool less = (pair->caller < caller) |
			    ((pair->caller == caller) & (pair->target < target));

		lo = less ? mid + 1 : lo;
		hi = less ? hi : mid;
	}

	if (policy && lo < count)
		hit = &policy->pairs[lo];
	found = hit && hit->caller == caller && hit->target == target;

	rcu_read_unlock();
	return found;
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
	unsigned int i, applied_count = 0;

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
		applied_count = count;
	}

	old = rcu_access_pointer(fgp_active_policy);
	rcu_assign_pointer(fgp_active_policy, new_policy);
	fgp_generation++;
	mutex_unlock(&fgp_policy_lock);

	if (old) {
		synchronize_rcu();
		kvfree(old);
	}
	pr_info("fgp policy applied: %u pair(s)\n", applied_count);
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
	state.reserved = 0;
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

static const struct genl_ops fgp_genl_ops[] = {
	{ .cmd = FGP_CMD_RESET, .flags = GENL_ADMIN_PERM, .doit = fgp_cmd_reset },
	{ .cmd = FGP_CMD_CHUNK, .flags = GENL_ADMIN_PERM, .doit = fgp_cmd_chunk },
	{ .cmd = FGP_CMD_COMMIT, .flags = GENL_ADMIN_PERM, .doit = fgp_cmd_commit },
	{ .cmd = FGP_CMD_GET_STATE, .flags = GENL_ADMIN_PERM, .doit = fgp_cmd_get_state },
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
		pr_info("fgp policy netlink ready (%s)\n",
			FGP_GENL_FAMILY_NAME);
	return ret;
}

static void fgp_policy_exit(void)
{
	struct fgp_policy *old;

	genl_unregister_family(&fgp_genl_family);

	mutex_lock(&fgp_policy_lock);
	old = rcu_access_pointer(fgp_active_policy);
	RCU_INIT_POINTER(fgp_active_policy, NULL);
	vfree(fgp_staging);
	fgp_staging = NULL;
	fgp_staging_total = 0;
	fgp_staging_len = 0;
	fgp_staging_active = false;
	mutex_unlock(&fgp_policy_lock);

	if (old) {
		synchronize_rcu();
		kvfree(old);
	}
}
