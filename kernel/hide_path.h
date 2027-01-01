// SPDX-License-Identifier: GPL-2.0-only
/*
 * Pure path component classification and hidden-package path matching.
 * Shared by zwc.c and the host parse harness; no kernel dependencies besides
 * bool, memcmp and strncmp.
 */
#pragma once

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

/*
 * Turn a path component into a compact descriptor.  The ASCII skeleton has
 * every non-printable/non-ASCII byte removed; a match against Android/data
 * directory names is only meaningful when the suspicious bit is set, which
 * is also true for every zero-width or other Unicode insertion.
 */
static inline unsigned char fgp_zwc_classify(const char *s, unsigned int len)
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

static inline bool fgp_zwc_dir_kind(unsigned int kind)
{
	return kind == FGP_ZWC_KIND_DATA || kind == FGP_ZWC_KIND_OBB ||
	       kind == FGP_ZWC_KIND_MEDIA;
}

/*
 * Absolute paths outside these roots cannot reach Android/{data,obb,media}
 * or a package's private data directory.  Skip only paths with a
 * canonical-looking root; any "."/".." component falls back to full parsing
 * so path tricks cannot bypass the hide check.
 */
static inline bool fgp_zwc_hide_prefix(const char *name)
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

static inline bool fgp_hide_uid_kind(unsigned int kind)
{
	return kind == FGP_ZWC_KIND_ZERO || kind == FGP_ZWC_KIND_NUM;
}

static inline unsigned int fgp_hide_kind(const unsigned char *kinds,
					 unsigned int i)
{
	return kinds[i] & FGP_ZWC_KIND_MASK;
}

/*
 * True when the component at idx is a package name directly below one of the
 * hidden package parents:
 *   data/data/<pkg>
 *   data/user/<n>/<pkg>
 *   data/user_de/<n>/<pkg>
 *   data/misc/profiles/cur/<n>/<pkg>
 *   data/misc/profiles/ref/<pkg> (and ref/<n>/<pkg>)
 *   Android/{data,obb,media}/<pkg> at any path depth
 */
static inline bool fgp_hide_path_match(const unsigned char *kinds,
				       unsigned int idx, unsigned char enc)
{
	unsigned int i, first;
	unsigned int prev2_kind, prev_kind;

	if (idx < 2)
		return false;
	prev2_kind = kinds[idx - 2] & FGP_ZWC_KIND_MASK;
	prev_kind = kinds[idx - 1] & FGP_ZWC_KIND_MASK;

	if (prev2_kind == FGP_ZWC_KIND_ANDROID &&
	    fgp_zwc_dir_kind(prev_kind)) {
		first = idx - 2;
	} else if (idx == 2 && fgp_hide_kind(kinds, 0) == FGP_ZWC_KIND_DATA &&
		   fgp_hide_kind(kinds, 1) == FGP_ZWC_KIND_DATA) {
		first = 0;
	} else if (idx == 3 && fgp_hide_kind(kinds, 0) == FGP_ZWC_KIND_DATA &&
		   fgp_hide_kind(kinds, 1) == FGP_ZWC_KIND_USER &&
		   fgp_hide_uid_kind(fgp_hide_kind(kinds, 2))) {
		first = 0;
	} else if (idx == 3 && fgp_hide_kind(kinds, 0) == FGP_ZWC_KIND_DATA &&
		   fgp_hide_kind(kinds, 1) == FGP_ZWC_KIND_USER_DE &&
		   fgp_hide_uid_kind(fgp_hide_kind(kinds, 2))) {
		first = 0;
	} else if (idx == 4 && fgp_hide_kind(kinds, 0) == FGP_ZWC_KIND_DATA &&
		   fgp_hide_kind(kinds, 1) == FGP_ZWC_KIND_MISC &&
		   fgp_hide_kind(kinds, 2) == FGP_ZWC_KIND_PROFILES &&
		   fgp_hide_kind(kinds, 3) == FGP_ZWC_KIND_REF) {
		first = 0;
	} else if (idx == 5 && fgp_hide_kind(kinds, 0) == FGP_ZWC_KIND_DATA &&
		   fgp_hide_kind(kinds, 1) == FGP_ZWC_KIND_MISC &&
		   fgp_hide_kind(kinds, 2) == FGP_ZWC_KIND_PROFILES &&
		   fgp_hide_kind(kinds, 3) == FGP_ZWC_KIND_CUR &&
		   fgp_hide_uid_kind(fgp_hide_kind(kinds, 4))) {
		first = 0;
	} else if (idx == 5 && fgp_hide_kind(kinds, 0) == FGP_ZWC_KIND_DATA &&
		   fgp_hide_kind(kinds, 1) == FGP_ZWC_KIND_MISC &&
		   fgp_hide_kind(kinds, 2) == FGP_ZWC_KIND_PROFILES &&
		   fgp_hide_kind(kinds, 3) == FGP_ZWC_KIND_REF &&
		   fgp_hide_uid_kind(fgp_hide_kind(kinds, 4))) {
		first = 0;
	} else {
		return false;
	}
	if (enc & FGP_ZWC_SUSPICIOUS)
		return false;
	for (i = first; i < idx; i++)
		if (kinds[i] & FGP_ZWC_SUSPICIOUS)
			return false;
	return true;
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
static inline unsigned char fgp_hide_classify_ascii(const char *s,
						    unsigned int len)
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
