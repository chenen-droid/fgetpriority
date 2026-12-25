// SPDX-License-Identifier: GPL-2.0-only
/*
 * Mutual-exclusion guard against Tosya.
 *
 * fgetpriority and Tosya both rewrite BL calls to find_user(), so loading
 * both leads to conflicting hooks (and a kprobe fallback that hijacks all
 * find_user() callers).  Refuse to initialize when Tosya is already present,
 * and reject later Tosya loads with -EBUSY before their init runs.
 */
#include <linux/limits.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/notifier.h>
#include <linux/string.h>

#define FGP_CONFLICT_MODULE_NAME "tosya"

static struct mutex *fgp_module_mutex;
static struct list_head *fgp_modules;
static bool fgp_conflict_armed;

static bool fgp_conflict_is_tosya(const char *name)
{
	return name && strcmp(name, FGP_CONFLICT_MODULE_NAME) == 0;
}

static int fgp_tosya_module_notify(struct notifier_block *nb,
				   unsigned long action, void *data)
{
	const struct module *mod = data;

	(void)nb;
	if (action != MODULE_STATE_COMING || !mod ||
	    !fgp_conflict_is_tosya(mod->name))
		return NOTIFY_DONE;

	pr_warn("fgetpriority: refusing conflicting module %s while active\n",
		mod->name);
	return notifier_from_errno(-EBUSY);
}

static struct notifier_block fgp_tosya_notifier = {
	.notifier_call = fgp_tosya_module_notify,
	.priority = INT_MAX,
};

static int fgp_conflict_check_builtin(void)
{
	if (kallsyms_lookup_name("tosya_find_user_ruled") ||
	    kallsyms_lookup_name("tosya_find_user_asm")) {
		pr_err("fgetpriority: conflicting Tosya symbols present in running kernel\n");
		return -EBUSY;
	}
	return 0;
}

#ifdef MODULE
/*
 * Remove this module from the kernel's modules list after initialization.
 * This hides it from /proc/modules, lsmod and module symbol enumeration in
 * /proc/kallsyms. The module is already pinned with try_module_get(), so
 * nothing needs to find it in the list to keep the hooks alive until reboot.
 */
void fgp_conflict_hide_self(void)
{
	if (!READ_ONCE(fgp_conflict_armed) || !fgp_module_mutex || !fgp_modules)
		return;
	mutex_lock(fgp_module_mutex);
	list_del_init(&THIS_MODULE->list);
	mutex_unlock(fgp_module_mutex);
}
#endif

static int fgp_conflict_init(void)
{
	struct module *mod;
	int ret;

	ret = fgp_conflict_check_builtin();
	if (ret)
		return ret;

	fgp_module_mutex = (struct mutex *)kallsyms_lookup_name("module_mutex");
	fgp_modules = (struct list_head *)kallsyms_lookup_name("modules");
	if (!fgp_module_mutex || !fgp_modules) {
		pr_err("fgetpriority: cannot inspect module list; refusing to load\n");
		return -EOPNOTSUPP;
	}

	ret = register_module_notifier(&fgp_tosya_notifier);
	if (ret) {
		pr_err("fgetpriority: module notifier registration failed: %d\n",
		       ret);
		return ret;
	}

	mutex_lock(fgp_module_mutex);
	list_for_each_entry(mod, fgp_modules, list) {
		if (fgp_conflict_is_tosya(mod->name)) {
			pr_err("fgetpriority: conflicting module %s is already loaded\n",
			       mod->name);
			ret = -EBUSY;
			break;
		}
	}
	mutex_unlock(fgp_module_mutex);

	if (ret) {
		unregister_module_notifier(&fgp_tosya_notifier);
		return ret;
	}

	WRITE_ONCE(fgp_conflict_armed, true);
	return 0;
}

static void fgp_conflict_exit(void)
{
	if (!READ_ONCE(fgp_conflict_armed))
		return;
	unregister_module_notifier(&fgp_tosya_notifier);
	WRITE_ONCE(fgp_conflict_armed, false);
}
