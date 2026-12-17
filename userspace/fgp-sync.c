// SPDX-License-Identifier: GPL-2.0-only
/*
 * fgp-sync: resolve HMA-OSS hidden-app rules into fgetpriority's kernel policy.
 *
 * Results are only the (caller appId, target appId) pairs HMA-OSS would
 * actually hide; everything else stays visible. With no policy loaded the
 * kernel fails open instead of treating every app UID as nonexistent.
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <linux/genetlink.h>
#include <linux/netlink.h>

#include "../kernel/fgp_policy_uapi.h"
#include "hma_oss_presets.h"

#ifndef NLA_ALIGNTO
#define NLA_ALIGNTO 4
#endif
#ifndef NLA_ALIGN
#define NLA_ALIGN(len) (((len) + NLA_ALIGNTO - 1) & ~(NLA_ALIGNTO - 1))
#endif
#ifndef NLA_HDRLEN
#define NLA_HDRLEN ((int)NLA_ALIGN(sizeof(struct nlattr)))
#endif

#define HMA_MISC_DIR "/data/misc"
#define HMA_SYSTEM_DIR "/data/system"
#define HMA_PREFIX "hide_my_applist_"
#define HMA_CONFIG_NAME "config.json"
#define HMA_CACHE_V2 "preset_cache_v2.json"
#define HMA_CACHE_OLD "preset_cache.json"
#define PACKAGES_LIST "/data/system/packages.list"
#define LOCK_PATH "/data/adb/modules/fgetpriority/fgp-sync.lock"

static void *xmalloc(size_t n)
{
	void *p = malloc(n ? n : 1);
	if (!p) abort();
	return p;
}

static void *xcalloc(size_t a, size_t b)
{
	void *p = calloc(a ? a : 1, b ? b : 1);
	if (!p) abort();
	return p;
}

static void *xrealloc(void *p, size_t n)
{
	void *q = realloc(p, n ? n : 1);
	if (!q) abort();
	return q;
}

static char *xstrdup(const char *s)
{
	char *p = strdup(s ? s : "");
	if (!p) abort();
	return p;
}

/* ---------------------------------------------------------------- strvec */

typedef struct {
	char **items;
	size_t n, cap;
} strvec;

static bool sv_has(const strvec *v, const char *s)
{
	for (size_t i = 0; i < v->n; i++)
		if (strcmp(v->items[i], s) == 0)
			return true;
	return false;
}

static void sv_add(strvec *v, const char *s)
{
	if (!s || sv_has(v, s))
		return;
	if (v->n == v->cap) {
		v->cap = v->cap ? v->cap * 2 : 16;
		v->items = xrealloc(v->items, v->cap * sizeof(*v->items));
	}
	v->items[v->n++] = xstrdup(s);
}

/* ------------------------------------------------------------- json DOM */

enum jtype { JV_NULL, JV_BOOL, JV_NUM, JV_STR, JV_ARR, JV_OBJ };

typedef struct jval jval;

struct jval {
	enum jtype type;
	union {
		bool b;
		double num;
		char *str;
		struct {
			jval **items;
			size_t n, cap;
		} arr;
		struct {
			char **keys;
			jval **vals;
			size_t n, cap;
		} obj;
	} u;
};

typedef struct {
	const char *s;
	size_t len, pos;
	int depth;
} jparser;

static void jp_ws(jparser *p)
{
	while (p->pos < p->len &&
	       (p->s[p->pos] == ' ' || p->s[p->pos] == '\t' ||
		p->s[p->pos] == '\r' || p->s[p->pos] == '\n'))
		p->pos++;
}

static jval *jp_value(jparser *p);

static int hexval(int c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

static int jp_hex4(jparser *p)
{
	int v = 0;
	for (int i = 0; i < 4; i++) {
		if (p->pos >= p->len)
			return -1;
		int h = hexval((unsigned char)p->s[p->pos++]);
		if (h < 0)
			return -1;
		v = (v << 4) | h;
	}
	return v;
}

static void buf_put_utf8(char **buf, size_t *len, size_t *cap, unsigned cp)
{
	char tmp[4];
	size_t n;

	if (cp <= 0x7f) {
		tmp[0] = (char)cp;
		n = 1;
	} else if (cp <= 0x7ff) {
		tmp[0] = (char)(0xc0 | (cp >> 6));
		tmp[1] = (char)(0x80 | (cp & 0x3f));
		n = 2;
	} else if (cp <= 0xffff) {
		tmp[0] = (char)(0xe0 | (cp >> 12));
		tmp[1] = (char)(0x80 | ((cp >> 6) & 0x3f));
		tmp[2] = (char)(0x80 | (cp & 0x3f));
		n = 3;
	} else {
		tmp[0] = (char)(0xf0 | (cp >> 18));
		tmp[1] = (char)(0x80 | ((cp >> 12) & 0x3f));
		tmp[2] = (char)(0x80 | ((cp >> 6) & 0x3f));
		tmp[3] = (char)(0x80 | (cp & 0x3f));
		n = 4;
	}
	if (*len + n + 1 > *cap) {
		*cap = (*cap ? *cap * 2 : 32);
		while (*len + n + 1 > *cap)
			*cap *= 2;
		*buf = xrealloc(*buf, *cap);
	}
	memcpy(*buf + *len, tmp, n);
	*len += n;
}

static char *jp_string(jparser *p)
{
	if (p->pos >= p->len || p->s[p->pos] != '"')
		return NULL;
	p->pos++;
	char *buf = NULL;
	size_t len = 0, cap = 0;

	while (p->pos < p->len) {
		unsigned char c = (unsigned char)p->s[p->pos++];

		if (c == '"') {
			if (len + 1 > cap) {
				cap = cap ? cap * 2 : 32;
				buf = xrealloc(buf, cap);
			}
			buf[len] = '\0';
			return buf;
		}
		if (c < 0x20) {
			free(buf);
			return NULL;
		}
		if (c != '\\') {
			if (len + 2 > cap) {
				cap = cap ? cap * 2 : 32;
				buf = xrealloc(buf, cap);
			}
			buf[len++] = (char)c;
			continue;
		}
		if (p->pos >= p->len) {
			free(buf);
			return NULL;
		}
		char esc = p->s[p->pos++];
		if (esc == '"' || esc == '\\' || esc == '/') {
			if (len + 2 > cap) {
				cap = cap ? cap * 2 : 32;
				buf = xrealloc(buf, cap);
			}
			buf[len++] = esc;
		} else if (esc == 'b' || esc == 'f' || esc == 'n' || esc == 'r' || esc == 't') {
			char ch = esc == 'b' ? '\b' : esc == 'f' ? '\f' :
				  esc == 'n' ? '\n' : esc == 'r' ? '\r' : '\t';
			if (len + 2 > cap) {
				cap = cap ? cap * 2 : 32;
				buf = xrealloc(buf, cap);
			}
			buf[len++] = ch;
		} else if (esc == 'u') {
			int cp = jp_hex4(p);
			if (cp < 0) {
				free(buf);
				return NULL;
			}
			if (cp >= 0xd800 && cp <= 0xdbff) {
				if (p->pos + 2 <= p->len && p->s[p->pos] == '\\' &&
				    p->s[p->pos + 1] == 'u') {
					p->pos += 2;
					int lo = jp_hex4(p);
					if (lo >= 0xdc00 && lo <= 0xdfff)
						cp = 0x10000 + ((cp - 0xd800) << 10) +
						     (lo - 0xdc00);
				}
			}
			buf_put_utf8(&buf, &len, &cap, (unsigned)cp);
		} else {
			free(buf);
			return NULL;
		}
	}
	free(buf);
	return NULL;
}

static void jp_push(jval ***items, size_t *n, size_t *cap, jval *v)
{
	if (*n == *cap) {
		*cap = *cap ? *cap * 2 : 8;
		*items = xrealloc(*items, *cap * sizeof(**items));
	}
	(*items)[(*n)++] = v;
}

static jval *jp_value(jparser *p)
{
	jp_ws(p);
	if (p->pos >= p->len || p->depth > 64)
		return NULL;
	char c = p->s[p->pos];

	if (c == '{' || c == '[') {
		p->depth++;
		p->pos++;
		jval *v = xcalloc(1, sizeof(*v));
		if (c == '{') {
			v->type = JV_OBJ;
			jp_ws(p);
			if (p->pos < p->len && p->s[p->pos] == '}') {
				p->pos++;
				p->depth--;
				return v;
			}
			for (;;) {
				jp_ws(p);
				char *key = jp_string(p);
				if (!key) {
					p->depth--;
					return NULL;
				}
				jp_ws(p);
				if (p->pos >= p->len || p->s[p->pos] != ':') {
					p->depth--;
					return NULL;
				}
				p->pos++;
				jval *val = jp_value(p);
				if (!val) {
					p->depth--;
					return NULL;
				}
				if (v->u.obj.n == v->u.obj.cap) {
					v->u.obj.cap = v->u.obj.cap ? v->u.obj.cap * 2 : 8;
					v->u.obj.keys = xrealloc(v->u.obj.keys,
								v->u.obj.cap * sizeof(char *));
					v->u.obj.vals = xrealloc(v->u.obj.vals,
								v->u.obj.cap * sizeof(jval *));
				}
				v->u.obj.keys[v->u.obj.n] = key;
				v->u.obj.vals[v->u.obj.n] = val;
				v->u.obj.n++;
				jp_ws(p);
				if (p->pos < p->len && p->s[p->pos] == ',') {
					p->pos++;
					continue;
				}
				if (p->pos < p->len && p->s[p->pos] == '}') {
					p->pos++;
					p->depth--;
					return v;
				}
				p->depth--;
				return NULL;
			}
		} else {
			v->type = JV_ARR;
			jp_ws(p);
			if (p->pos < p->len && p->s[p->pos] == ']') {
				p->pos++;
				p->depth--;
				return v;
			}
			for (;;) {
				jval *item = jp_value(p);
				if (!item) {
					p->depth--;
					return NULL;
				}
				jp_push(&v->u.arr.items, &v->u.arr.n, &v->u.arr.cap, item);
				jp_ws(p);
				if (p->pos < p->len && p->s[p->pos] == ',') {
					p->pos++;
					continue;
				}
				if (p->pos < p->len && p->s[p->pos] == ']') {
					p->pos++;
					p->depth--;
					return v;
				}
				p->depth--;
				return NULL;
			}
		}
	}

	jval *v = xcalloc(1, sizeof(*v));
	if (c == '"') {
		v->type = JV_STR;
		v->u.str = jp_string(p);
		if (!v->u.str)
			return NULL;
		return v;
	}
	if (!strncmp(p->s + p->pos, "true", 4) && p->pos + 4 <= p->len) {
		p->pos += 4;
		v->type = JV_BOOL;
		v->u.b = true;
		return v;
	}
	if (!strncmp(p->s + p->pos, "false", 5) && p->pos + 5 <= p->len) {
		p->pos += 5;
		v->type = JV_BOOL;
		v->u.b = false;
		return v;
	}
	if (!strncmp(p->s + p->pos, "null", 4) && p->pos + 4 <= p->len) {
		p->pos += 4;
		v->type = JV_NULL;
		return v;
	}
	if (c == '-' || (c >= '0' && c <= '9')) {
		char *end = NULL;
		errno = 0;
		double d = strtod(p->s + p->pos, &end);
		if (!end || end == p->s + p->pos || end > p->s + p->len)
			return NULL;
		p->pos = (size_t)(end - p->s);
		v->type = JV_NUM;
		v->u.num = d;
		return v;
	}
	return NULL;
}

static jval *jparse_file(const char *path)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return NULL;
	struct stat st;
	if (fstat(fd, &st) != 0 || st.st_size <= 0 || st.st_size > 16 * 1024 * 1024) {
		close(fd);
		return NULL;
	}
	size_t len = (size_t)st.st_size;
	char *buf = xmalloc(len + 1);
	size_t off = 0;
	while (off < len) {
		ssize_t r = read(fd, buf + off, len - off);
		if (r < 0) {
			if (errno == EINTR)
				continue;
			close(fd);
			free(buf);
			return NULL;
		}
		if (r == 0)
			break;
		off += (size_t)r;
	}
	close(fd);
	buf[off] = '\0';

	jparser p = { .s = buf, .len = off, .pos = 0, .depth = 0 };
	jval *v = jp_value(&p);
	free(buf);
	return v;
}

static jval *j_get(jval *obj, const char *key)
{
	if (!obj || obj->type != JV_OBJ)
		return NULL;
	for (size_t i = obj->u.obj.n; i > 0; i--) {
		if (strcmp(obj->u.obj.keys[i - 1], key) == 0)
			return obj->u.obj.vals[i - 1];
	}
	return NULL;
}

static const char *j_str(jval *v)
{
	return v && v->type == JV_STR ? v->u.str : NULL;
}

static bool j_bool(jval *v, bool def)
{
	if (!v)
		return def;
	if (v->type == JV_BOOL)
		return v->u.b;
	return def;
}

static void jarr_to_sv(jval *arr, strvec *out)
{
	if (!arr || arr->type != JV_ARR)
		return;
	for (size_t i = 0; i < arr->u.arr.n; i++) {
		const char *s = j_str(arr->u.arr.items[i]);
		if (s)
			sv_add(out, s);
	}
}

/* ------------------------------------------------------- HMA-OSS rules */

typedef struct {
	char *name;
	bool use_whitelist;
	bool exclude_system_apps;
	strvec extra_app;
	strvec extra_opposite;
	strvec templates;
	strvec presets;
} app_cfg;

typedef struct {
	char *name;
	strvec app_list;
} tpl_def;

typedef struct {
	char *name;
	strvec packages;
} preset_set;

typedef struct {
	app_cfg *apps;
	size_t n_apps, cap_apps;
	tpl_def *tpls;
	size_t n_tpls, cap_tpls;
	preset_set *presets;
	size_t n_presets, cap_presets;
	strvec ignored_presets;
	strvec gms_connected;
} hma_rules;

static const char *const hma_reserved_packages[] = {
	"android",
	"android.media",
	"android.uid.system",
	"android.uid.shell",
	"android.uid.systemui",
	"com.android.permissioncontroller",
	"com.android.providers.downloads",
	"com.android.providers.downloads.ui",
	"com.android.providers.media",
	"com.android.providers.media.module",
	"com.android.providers.settings",
	"com.google.android.providers.media.module",
	"com.google.android.permissioncontroller",
	"com.miui.securitycenter",
};
#define HMA_RESERVED_COUNT \
	(sizeof(hma_reserved_packages) / sizeof(hma_reserved_packages[0]))

static const char *const hma_gms_callers[] = {
	"com.google.android.gms",
	"com.google.android.gsf",
	"com.android.vending",
};
#define HMA_GMS_CALLER_COUNT \
	(sizeof(hma_gms_callers) / sizeof(hma_gms_callers[0]))

static const char *const hma_manager_package = "org.frknkrc44.hma_oss";

static preset_set *find_preset(hma_rules *r, const char *name, bool create)
{
	for (size_t i = 0; i < r->n_presets; i++)
		if (strcmp(r->presets[i].name, name) == 0)
			return &r->presets[i];
	if (!create)
		return NULL;
	if (r->n_presets == r->cap_presets) {
		r->cap_presets = r->cap_presets ? r->cap_presets * 2 : 16;
		r->presets = xrealloc(r->presets,
				      r->cap_presets * sizeof(*r->presets));
	}
	preset_set *p = &r->presets[r->n_presets++];
	memset(p, 0, sizeof(*p));
	p->name = xstrdup(name);
	return p;
}

static void init_static_presets(hma_rules *r)
{
	for (size_t i = 0; i < HMA_STATIC_PRESET_COUNT; i++) {
		const struct hma_static_preset *sp = &hma_static_presets[i];
		preset_set *p = find_preset(r, sp->name, true);
		for (size_t j = 0; j < sp->count; j++)
			sv_add(&p->packages, sp->packages[j]);
	}
}

static bool load_preset_cache(hma_rules *r, const char *config_dir)
{
	char path[PATH_MAX];
	snprintf(path, sizeof(path), "%s/%s", config_dir, HMA_CACHE_V2);
	jval *root = jparse_file(path);
	if (!root) {
		snprintf(path, sizeof(path), "%s/%s", config_dir, HMA_CACHE_OLD);
		root = jparse_file(path);
	}
	if (!root)
		return false;
	/* Preserve the explicitly ignored app from RiskyPackageUtils. */
	sv_add(&r->gms_connected, "com.anydesk.anydeskandroid");

	jval *cache = j_get(root, "cache");
	if (cache && cache->type == JV_OBJ) {
		for (size_t i = 0; i < cache->u.obj.n; i++) {
			const char *name = cache->u.obj.keys[i];
			jval *arr = cache->u.obj.vals[i];
			preset_set *p = find_preset(r, name, true);
			jarr_to_sv(arr, &p->packages);
		}
	}
	jval *risky = j_get(root, "riskyPackageCache");
	if (risky && risky->type == JV_ARR) {
		for (size_t i = 0; i < risky->u.arr.n; i++) {
			const char *s = j_str(risky->u.arr.items[i]);
			if (s)
				sv_add(&r->gms_connected, s);
		}
	}
	return true;
}

static bool parse_hma_config(const char *config_path, const char *config_dir,
			     hma_rules *r)
{
	memset(r, 0, sizeof(*r));
	init_static_presets(r);
	sv_add(&r->gms_connected, "com.anydesk.anydeskandroid");
	load_preset_cache(r, config_dir);

	jval *root = jparse_file(config_path);
	if (!root || root->type != JV_OBJ)
		return false;

	jarr_to_sv(j_get(root, "ignoredPackagesForPresets"), &r->ignored_presets);

	jval *templates = j_get(root, "templates");
	if (templates && templates->type == JV_OBJ) {
		for (size_t i = 0; i < templates->u.obj.n; i++) {
			const char *name = templates->u.obj.keys[i];
			jval *tpl = templates->u.obj.vals[i];
			if (!tpl || tpl->type != JV_OBJ)
				continue;
			if (r->n_tpls == r->cap_tpls) {
				r->cap_tpls = r->cap_tpls ? r->cap_tpls * 2 : 8;
				r->tpls = xrealloc(r->tpls,
						   r->cap_tpls * sizeof(*r->tpls));
			}
			tpl_def *td = &r->tpls[r->n_tpls++];
			memset(td, 0, sizeof(*td));
			td->name = xstrdup(name);
			jarr_to_sv(j_get(tpl, "appList"), &td->app_list);
		}
	}

	jval *scope = j_get(root, "scope");
	if (scope && scope->type == JV_OBJ) {
		for (size_t i = 0; i < scope->u.obj.n; i++) {
			const char *name = scope->u.obj.keys[i];
			jval *entry = scope->u.obj.vals[i];
			if (!entry || entry->type != JV_OBJ)
				continue;
			if (r->n_apps == r->cap_apps) {
				r->cap_apps = r->cap_apps ? r->cap_apps * 2 : 16;
				r->apps = xrealloc(r->apps,
						   r->cap_apps * sizeof(*r->apps));
			}
			app_cfg *ac = &r->apps[r->n_apps++];
			memset(ac, 0, sizeof(*ac));
			ac->name = xstrdup(name);
			ac->use_whitelist = j_bool(j_get(entry, "useWhitelist"), false);
			ac->exclude_system_apps =
				j_bool(j_get(entry, "excludeSystemApps"), true);
			jarr_to_sv(j_get(entry, "extraAppList"), &ac->extra_app);
			jarr_to_sv(j_get(entry, "extraOppositeAppList"),
				   &ac->extra_opposite);
			jarr_to_sv(j_get(entry, "applyTemplates"), &ac->templates);
			jarr_to_sv(j_get(entry, "applyPresets"), &ac->presets);
		}
	}
	return true;
}

/* --------------------------------------------------------- package DB */

typedef struct {
	char *name;
	unsigned int appid;
	bool system;
} pkg_entry;

typedef struct {
	pkg_entry *v;
	size_t n, cap;
} pkg_db;

static pkg_entry *pkg_find(pkg_db *db, const char *name)
{
	for (size_t i = 0; i < db->n; i++)
		if (strcmp(db->v[i].name, name) == 0)
			return &db->v[i];
	return NULL;
}

static pkg_entry *pkg_add(pkg_db *db, const char *name, unsigned int appid)
{
	pkg_entry *e = pkg_find(db, name);
	if (e) {
		if (!e->appid)
			e->appid = appid;
		return e;
	}
	if (db->n == db->cap) {
		db->cap = db->cap ? db->cap * 2 : 128;
		db->v = xrealloc(db->v, db->cap * sizeof(*db->v));
	}
	e = &db->v[db->n++];
	e->name = xstrdup(name);
	e->appid = appid;
	e->system = false;
	return e;
}

static char *run_capture(const char *cmd)
{
	int pfd[2];
	if (pipe(pfd) != 0)
		return NULL;
	pid_t pid = fork();
	if (pid < 0) {
		close(pfd[0]);
		close(pfd[1]);
		return NULL;
	}
	if (pid == 0) {
		dup2(pfd[1], STDOUT_FILENO);
		int devnull = open("/dev/null", O_WRONLY);
		if (devnull >= 0) {
			dup2(devnull, STDERR_FILENO);
			close(devnull);
		}
		close(pfd[0]);
		close(pfd[1]);
		execl("/system/bin/sh", "sh", "-c", cmd, (char *)NULL);
		_exit(127);
	}
	close(pfd[1]);
	size_t cap = 4096, len = 0;
	char *buf = xmalloc(cap);
	for (;;) {
		if (len + 1024 > cap) {
			cap *= 2;
			buf = xrealloc(buf, cap);
		}
		ssize_t r = read(pfd[0], buf + len, cap - len - 1);
		if (r < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (r == 0)
			break;
		len += (size_t)r;
	}
	close(pfd[0]);
	waitpid(pid, NULL, 0);
	buf[len] = '\0';
	return buf;
}

static bool load_packages_file(pkg_db *db, const char *path)
{
	FILE *f = fopen(path, "r");
	if (!f)
		return false;
	char line[8192];
	while (fgets(line, sizeof(line), f)) {
		char name[512];
		long uid = -1;
		if (sscanf(line, "%511s %ld", name, &uid) != 2 || uid < 0)
			continue;
		if (name[0] == '#' || !strcmp(name, "shared_user"))
			continue;
		pkg_add(db, name, (unsigned int)(uid % 100000));
	}
	fclose(f);
	return db->n > 0;
}

static void load_packages_cmd(pkg_db *db)
{
	char *out = run_capture("/system/bin/cmd package list packages -U");
	if (!out)
		return;
	char *save = NULL;
	for (char *line = strtok_r(out, "\n", &save); line;
	     line = strtok_r(NULL, "\n", &save)) {
		if (strncmp(line, "package:", 8) != 0)
			continue;
		char *name = line + 8;
		char *uidsp = strstr(name, " uid:");
		if (!uidsp)
			continue;
		*uidsp = '\0';
		unsigned long uid = strtoul(uidsp + 5, NULL, 10);
		pkg_add(db, name, (unsigned int)(uid % 100000));
	}
	free(out);
}

static void load_system_flags(pkg_db *db)
{
	char *out = run_capture("/system/bin/cmd package list packages -s");
	if (!out)
		return;
	char *save = NULL;
	for (char *line = strtok_r(out, "\n", &save); line;
	     line = strtok_r(NULL, "\n", &save)) {
		if (strncmp(line, "package:", 8) != 0)
			continue;
		char *name = line + 8;
		char *nl = strchr(name, '\r');
		if (nl)
			*nl = '\0';
		pkg_entry *e = pkg_find(db, name);
		if (e)
			e->system = true;
	}
	free(out);
}

/* --------------------------------------------------------- rule eval */

static app_cfg *find_app(hma_rules *r, const char *caller)
{
	for (size_t i = 0; i < r->n_apps; i++)
		if (strcmp(r->apps[i].name, caller) == 0)
			return &r->apps[i];
	return NULL;
}

static tpl_def *find_tpl(hma_rules *r, const char *name)
{
	for (size_t i = 0; i < r->n_tpls; i++)
		if (strcmp(r->tpls[i].name, name) == 0)
			return &r->tpls[i];
	return NULL;
}

static bool preset_contains(hma_rules *r, const char *preset, const char *target)
{
	preset_set *p = find_preset(r, preset, false);
	return p && sv_has(&p->packages, target);
}

static bool is_reserved(const char *pkg)
{
	for (size_t i = 0; i < HMA_RESERVED_COUNT; i++)
		if (strcmp(hma_reserved_packages[i], pkg) == 0)
			return true;
	return false;
}

static bool is_gms_caller(const char *caller)
{
	for (size_t i = 0; i < HMA_GMS_CALLER_COUNT; i++)
		if (strcmp(hma_gms_callers[i], caller) == 0)
			return true;
	return false;
}

static bool is_gms_ignored(hma_rules *r, const char *caller, const char *target)
{
	return is_gms_caller(caller) && sv_has(&r->gms_connected, target);
}

static bool should_hide_int(hma_rules *r, app_cfg *ac, const char *caller,
			    const char *target, bool target_system)
{
	if (sv_has(&ac->extra_app, target))
		return !ac->use_whitelist;
	if (sv_has(&ac->extra_opposite, target))
		return ac->use_whitelist;

	for (size_t i = 0; i < ac->templates.n; i++) {
		tpl_def *td = find_tpl(r, ac->templates.items[i]);
		if (!td)
			continue;
		if (sv_has(&td->app_list, target))
			return !ac->use_whitelist &&
			       !is_gms_ignored(r, caller, target);
	}

	if (!sv_has(&r->ignored_presets, target)) {
		for (size_t i = 0; i < ac->presets.n; i++) {
			if (preset_contains(r, ac->presets.items[i], target))
				return !is_gms_ignored(r, caller, target);
		}
	}

	if (ac->use_whitelist && ac->exclude_system_apps && target_system)
		return false;
	return ac->use_whitelist;
}

static bool hma_should_hide(hma_rules *r, const char *caller,
			    const char *target, bool target_system)
{
	if (strcmp(caller, hma_manager_package) == 0)
		return false;
	if (is_reserved(caller) || is_reserved(target))
		return false;
	if (strcmp(caller, target) == 0)
		return false;
	app_cfg *ac = find_app(r, caller);
	if (!ac)
		return false;
	return should_hide_int(r, ac, caller, target, target_system);
}

/* --------------------------------------------------------- pair table */

typedef struct {
	unsigned int caller;
	unsigned int target;
} fgp_pair;

typedef struct {
	fgp_pair *v;
	size_t n, cap;
} pair_vec;

static void pairs_add(pair_vec *pv, unsigned int caller, unsigned int target)
{
	if (pv->n == pv->cap) {
		pv->cap = pv->cap ? pv->cap * 2 : 1024;
		pv->v = xrealloc(pv->v, pv->cap * sizeof(*pv->v));
	}
	pv->v[pv->n].caller = caller;
	pv->v[pv->n].target = target;
	pv->n++;
}

static int pair_cmp(const void *a, const void *b)
{
	const fgp_pair *x = a, *y = b;
	if (x->caller != y->caller)
		return x->caller < y->caller ? -1 : 1;
	if (x->target != y->target)
		return x->target < y->target ? -1 : 1;
	return 0;
}

static void pairs_dedupe(pair_vec *pv)
{
	if (!pv->n)
		return;
	qsort(pv->v, pv->n, sizeof(*pv->v), pair_cmp);
	size_t out = 1;
	for (size_t i = 1; i < pv->n; i++) {
		if (pair_cmp(&pv->v[i], &pv->v[out - 1]) != 0)
			pv->v[out++] = pv->v[i];
	}
	pv->n = out;
}

static void build_policy(hma_rules *r, pkg_db *db, pair_vec *pv)
{
	for (size_t i = 0; i < r->n_apps; i++) {
		app_cfg *ac = &r->apps[i];
		pkg_entry *caller_pkg = pkg_find(db, ac->name);
		if (!caller_pkg || caller_pkg->appid < FGP_APP_UID_MIN ||
		    caller_pkg->appid > FGP_APP_UID_MAX)
			continue;
		if (!strcmp(ac->name, hma_manager_package) || is_reserved(ac->name))
			continue;

		for (size_t j = 0; j < db->n; j++) {
			pkg_entry *target = &db->v[j];
			if (target->appid < FGP_APP_UID_MIN ||
			    target->appid > FGP_APP_UID_MAX)
				continue;
			if (!strcmp(ac->name, target->name))
				continue;
			if (hma_should_hide(r, ac->name, target->name, target->system))
				pairs_add(pv, caller_pkg->appid, target->appid);
		}
	}
	pairs_dedupe(pv);
}

/* ----------------------------------------------------------- netlink */

static int nl_open(void)
{
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
	if (fd < 0)
		return -1;
	struct sockaddr_nl addr;
	memset(&addr, 0, sizeof(addr));
	addr.nl_family = AF_NETLINK;
	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		close(fd);
		return -1;
	}
	struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	return fd;
}

static int nl_send(int fd, void *buf, size_t len)
{
	struct sockaddr_nl dst;
	memset(&dst, 0, sizeof(dst));
	dst.nl_family = AF_NETLINK;
	return (int)sendto(fd, buf, len, 0, (struct sockaddr *)&dst, sizeof(dst));
}

static uint16_t resolve_genl_family(int fd)
{
	uint8_t buf[256];
	memset(buf, 0, sizeof(buf));
	const size_t name_len = strlen(FGP_GENL_FAMILY_NAME) + 1;
	const size_t attr_len = NLA_HDRLEN + name_len;
	const size_t genl_len = GENL_HDRLEN + attr_len;

	struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
	nlh->nlmsg_len = NLMSG_LENGTH(genl_len);
	nlh->nlmsg_type = GENL_ID_CTRL;
	nlh->nlmsg_flags = NLM_F_REQUEST;
	nlh->nlmsg_seq = 1;
	struct genlmsghdr *gh = (struct genlmsghdr *)NLMSG_DATA(nlh);
	gh->cmd = CTRL_CMD_GETFAMILY;
	gh->version = 1;
	struct nlattr *na = (struct nlattr *)((char *)gh + GENL_HDRLEN);
	na->nla_type = CTRL_ATTR_FAMILY_NAME;
	na->nla_len = (uint16_t)attr_len;
	memcpy((char *)na + NLA_HDRLEN, FGP_GENL_FAMILY_NAME, name_len);

	if (nl_send(fd, buf, NLMSG_ALIGN(nlh->nlmsg_len)) < 0)
		return 0;

	uint8_t reply[8192];
	ssize_t r = recv(fd, reply, sizeof(reply), 0);
	if (r <= 0)
		return 0;

	struct nlmsghdr *rh = (struct nlmsghdr *)reply;
	int rem = (int)r;
	while (rem >= (int)sizeof(struct nlmsghdr) &&
		       rh->nlmsg_len >= sizeof(struct nlmsghdr) &&
		       (int)rh->nlmsg_len <= rem) {
		if (rh->nlmsg_type == GENL_ID_CTRL) {
			if (rh->nlmsg_len >= NLMSG_HDRLEN + GENL_HDRLEN) {
				struct genlmsghdr *rgh = (struct genlmsghdr *)NLMSG_DATA(rh);
				int arem = (int)rh->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
				struct nlattr *a = (struct nlattr *)((char *)rgh + GENL_HDRLEN);
				while (arem >= (int)sizeof(*a) &&
				       a->nla_len >= (int)sizeof(*a) && a->nla_len <= arem) {
					if (a->nla_type == CTRL_ATTR_FAMILY_ID &&
					    a->nla_len >= NLA_HDRLEN + 2) {
						uint16_t id;
						memcpy(&id, (char *)a + NLA_HDRLEN, 2);
						return id;
					}
					int step = (int)NLA_ALIGN(a->nla_len);
					arem -= step;
					a = (struct nlattr *)((char *)a + step);
				}
			}
		}
		rh = NLMSG_NEXT(rh, rem);
	}
	return 0;
}

static int genl_ack(int fd, uint16_t family, uint8_t cmd,
		    const void *blob, size_t blob_len)
{
	size_t attr_len = blob ? (NLA_HDRLEN + blob_len) : 0;
	size_t payload = GENL_HDRLEN + attr_len;
	size_t total = NLMSG_SPACE(payload);
	uint8_t *buf = xcalloc(1, total);
	static uint32_t seq = 10;

	struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
	nlh->nlmsg_len = NLMSG_LENGTH(payload);
	nlh->nlmsg_type = family;
	nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	nlh->nlmsg_seq = ++seq;
	struct genlmsghdr *gh = (struct genlmsghdr *)NLMSG_DATA(nlh);
	gh->cmd = cmd;
	gh->version = FGP_GENL_VERSION;
	if (blob) {
		struct nlattr *na = (struct nlattr *)((char *)gh + GENL_HDRLEN);
		na->nla_type = FGP_ATTR_BLOB;
		na->nla_len = (uint16_t)attr_len;
		memcpy((char *)na + NLA_HDRLEN, blob, blob_len);
	}

	int ret = -1;
	if (nl_send(fd, buf, NLMSG_ALIGN(nlh->nlmsg_len)) >= 0) {
		uint8_t reply[8192];
		for (;;) {
			ssize_t r = recv(fd, reply, sizeof(reply), 0);
			if (r <= 0) {
				ret = -errno;
				break;
			}
			struct nlmsghdr *rh = (struct nlmsghdr *)reply;
			int rem = (int)r;
			bool done = false;
			while (rem >= (int)sizeof(struct nlmsghdr) &&
		       rh->nlmsg_len >= sizeof(struct nlmsghdr) &&
		       (int)rh->nlmsg_len <= rem) {
				if (rh->nlmsg_seq == nlh->nlmsg_seq &&
				    rh->nlmsg_type == NLMSG_ERROR) {
					struct nlmsgerr *e = (struct nlmsgerr *)NLMSG_DATA(rh);
					ret = e->error;
					done = true;
					break;
				}
				rh = NLMSG_NEXT(rh, rem);
			}
			if (done)
				break;
		}
	}
	free(buf);
	return ret;
}

static int push_policy(const pair_vec *pv)
{
	size_t bytes = pv->n * sizeof(fgp_pair);
	if (bytes > FGP_POLICY_MAX_BYTES) {
		fprintf(stderr, "fgp-sync: policy too large (%zu bytes)\n", bytes);
		return -1;
	}
	int fd = nl_open();
	if (fd < 0) {
		fprintf(stderr, "fgp-sync: netlink socket: %s\n", strerror(errno));
		return -1;
	}
	uint16_t family = resolve_genl_family(fd);
	if (!family) {
		fprintf(stderr, "fgp-sync: generic netlink family not found (module loaded?)\n");
		close(fd);
		return -1;
	}

	int rc;
	struct fgp_reset reset = { .bytes = (unsigned int)bytes };
	rc = genl_ack(fd, family, FGP_CMD_RESET, &reset, sizeof(reset));
	if (rc) {
		fprintf(stderr, "fgp-sync: reset failed: %d\n", rc);
		close(fd);
		return -1;
	}

	const size_t chunk_bytes = 32768;
	size_t off = 0;
	while (off < bytes) {
		size_t n = bytes - off;
		if (n > chunk_bytes)
			n = chunk_bytes;
		size_t blob_len = sizeof(struct fgp_chunk_hdr) + n;
		uint8_t *blob = xmalloc(blob_len);
		struct fgp_chunk_hdr hdr = {
			.offset = (unsigned int)off,
			.len = (unsigned int)n,
		};
		memcpy(blob, &hdr, sizeof(hdr));
		memcpy(blob + sizeof(hdr), (const uint8_t *)pv->v + off, n);
		rc = genl_ack(fd, family, FGP_CMD_CHUNK, blob, blob_len);
		free(blob);
		if (rc) {
			fprintf(stderr, "fgp-sync: chunk at %zu failed: %d\n", off, rc);
			close(fd);
			return -1;
		}
		off += n;
	}

	rc = genl_ack(fd, family, FGP_CMD_COMMIT, NULL, 0);
	if (rc)
		fprintf(stderr, "fgp-sync: commit failed: %d\n", rc);
	close(fd);
	return rc ? -1 : 0;
}

/* ---------------------------------------------------------- discovery */

static bool find_config_path(char *config_out, size_t config_sz,
			     char *dir_out, size_t dir_sz)
{
	const char *roots[] = { HMA_MISC_DIR, HMA_SYSTEM_DIR };
	bool found = false;
	time_t best_mtime = 0;

	for (size_t ri = 0; ri < sizeof(roots) / sizeof(roots[0]); ri++) {
		DIR *d = opendir(roots[ri]);
		if (!d)
			continue;
		struct dirent *de;
		while ((de = readdir(d)) != NULL) {
			if (strncmp(de->d_name, HMA_PREFIX, strlen(HMA_PREFIX)) != 0)
				continue;
			char dir[PATH_MAX], cfg[PATH_MAX];
			snprintf(dir, sizeof(dir), "%s/%s", roots[ri], de->d_name);
			snprintf(cfg, sizeof(cfg), "%s/%s", dir, HMA_CONFIG_NAME);
			struct stat st;
			if (stat(cfg, &st) != 0 || !S_ISREG(st.st_mode))
				continue;
			if (!found || st.st_mtime > best_mtime) {
				found = true;
				best_mtime = st.st_mtime;
				snprintf(config_out, config_sz, "%s", cfg);
				snprintf(dir_out, dir_sz, "%s", dir);
			}
		}
		closedir(d);
	}
	return found;
}

typedef struct {
	char config_path[PATH_MAX];
	char config_dir[PATH_MAX];
} sync_result;

static int sync_once(bool dump)
{
	sync_result sr;
	memset(&sr, 0, sizeof(sr));
	if (!find_config_path(sr.config_path, sizeof(sr.config_path),
			      sr.config_dir, sizeof(sr.config_dir))) {
		fprintf(stderr, "fgp-sync: HMA-OSS config not found\n");
		return -1;
	}

	hma_rules rules;
	if (!parse_hma_config(sr.config_path, sr.config_dir, &rules)) {
		fprintf(stderr, "fgp-sync: failed to parse %s\n", sr.config_path);
		return -1;
	}

	pkg_db db = {0};
	if (!load_packages_file(&db, PACKAGES_LIST)) {
		load_packages_cmd(&db);
	}
	if (!db.n) {
		fprintf(stderr, "fgp-sync: cannot load package list\n");
		return -1;
	}
	load_system_flags(&db);

	pair_vec pv = {0};
	build_policy(&rules, &db, &pv);

	if (dump) {
		printf("# config: %s\n", sr.config_path);
		printf("# packages: %zu, pairs: %zu\n", db.n, pv.n);
		for (size_t i = 0; i < pv.n; i++)
			printf("%u %u\n", pv.v[i].caller, pv.v[i].target);
		free(pv.v);
		return 0;
	}

	int rc = push_policy(&pv);
	fprintf(stderr, "fgp-sync: %zu pair(s) from %zu app config(s): %s\n",
		pv.n, rules.n_apps, rc ? "FAILED" : "applied");
	free(pv.v);
	return rc;
}

/* ------------------------------------------------------------- daemon */

static volatile sig_atomic_t daemon_stop;

static void on_signal(int sig)
{
	(void)sig;
	daemon_stop = 1;
}

static int add_watch(int ifd, const char *path, uint32_t mask)
{
	if (!path || !*path)
		return -1;
	return inotify_add_watch(ifd, path, mask);
}

static int run_daemon(void)
{
	int lockfd = open(LOCK_PATH, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
	if (lockfd >= 0 && flock(lockfd, LOCK_EX | LOCK_NB) != 0) {
		close(lockfd);
		return 0; /* another instance is already running */
	}

	signal(SIGTERM, on_signal);
	signal(SIGINT, on_signal);

	sync_once(false);

	int ifd = inotify_init1(IN_CLOEXEC);
	if (ifd < 0)
		return 1;

	char cfg_path[PATH_MAX] = {0}, cfg_dir[PATH_MAX] = {0};
	char cache2[PATH_MAX] = {0}, cache1[PATH_MAX] = {0};
	int wd_misc = add_watch(ifd, HMA_MISC_DIR,
				IN_CREATE | IN_MOVED_TO | IN_DELETE | IN_ATTRIB);
	int wd_sys = add_watch(ifd, HMA_SYSTEM_DIR,
			       IN_CREATE | IN_MOVED_TO | IN_CLOSE_WRITE | IN_ATTRIB);
	int wd_pkgs = -1;
	int wd_dir = -1, wd_cfg = -1, wd_c2 = -1, wd_c1 = -1;

	for (;;) {
		wd_pkgs = add_watch(ifd, PACKAGES_LIST,
				    IN_CLOSE_WRITE | IN_MOVED_TO |
				    IN_DELETE_SELF | IN_MOVE_SELF | IN_ATTRIB);
		if (find_config_path(cfg_path, sizeof(cfg_path),
				     cfg_dir, sizeof(cfg_dir))) {
			snprintf(cache2, sizeof(cache2), "%s/%s", cfg_dir, HMA_CACHE_V2);
			snprintf(cache1, sizeof(cache1), "%s/%s", cfg_dir, HMA_CACHE_OLD);
			wd_dir = add_watch(ifd, cfg_dir,
					   IN_CREATE | IN_MOVED_TO | IN_DELETE |
					   IN_CLOSE_WRITE | IN_ATTRIB);
			wd_cfg = add_watch(ifd, cfg_path,
					   IN_CLOSE_WRITE | IN_MOVED_TO |
					   IN_ATTRIB | IN_DELETE_SELF | IN_MOVE_SELF);
			wd_c2 = add_watch(ifd, cache2,
					  IN_CLOSE_WRITE | IN_MOVED_TO |
					  IN_ATTRIB | IN_DELETE_SELF | IN_MOVE_SELF);
			wd_c1 = add_watch(ifd, cache1,
					  IN_CLOSE_WRITE | IN_MOVED_TO |
					  IN_ATTRIB | IN_DELETE_SELF | IN_MOVE_SELF);
		}
		(void)wd_misc;
		(void)wd_sys;
		(void)wd_pkgs;

		struct pollfd pfd = { .fd = ifd, .events = POLLIN };
		int pr = poll(&pfd, 1, -1);
		if (pr < 0) {
			if (errno == EINTR) {
				if (daemon_stop)
					break;
				continue;
			}
			break;
		}
		if (daemon_stop)
			break;

		/* Drain pending events and debounce writer bursts. */
		char evbuf[4096] __attribute__((aligned(__alignof__(struct inotify_event))));
		bool saw = false;
		for (;;) {
			struct pollfd q = { .fd = ifd, .events = POLLIN };
			if (!saw) {
				ssize_t n = read(ifd, evbuf, sizeof(evbuf));
				if (n > 0)
					saw = true;
			}
			if (poll(&q, 1, 50) <= 0)
				break;
			ssize_t n = read(ifd, evbuf, sizeof(evbuf));
			if (n <= 0)
				break;
		}
		if (!saw)
			continue;
		usleep(200000);
		while (read(ifd, evbuf, sizeof(evbuf)) > 0)
			;
		(void)wd_dir;
		(void)wd_cfg;
		(void)wd_c2;
		(void)wd_c1;
		sync_once(false);
	}
	close(ifd);
	if (lockfd >= 0)
		close(lockfd);
	return 0;
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"usage: %s [--once] [--dump] [--daemon]\n"
		"  --once    resolve config and upload policy once (default)\n"
		"  --dump    print resolved caller/target appId pairs\n"
		"  --daemon  keep watching HMA-OSS config and re-sync\n",
		prog);
}

int main(int argc, char **argv)
{
	bool once = true, dump = false, daemon = false;
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--once")) {
			once = true;
		} else if (!strcmp(argv[i], "--dump")) {
			dump = true;
		} else if (!strcmp(argv[i], "--daemon")) {
			daemon = true;
			once = false;
		} else if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
			usage(argv[0]);
			return 0;
		} else {
			fprintf(stderr, "fgp-sync: unknown argument: %s\n", argv[i]);
			usage(argv[0]);
			return 2;
		}
	}

	if (daemon)
		return run_daemon();
	(void)once;
	return sync_once(dump) == 0 ? 0 : 1;
}
