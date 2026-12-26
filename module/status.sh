#!/system/bin/sh
# Module-card output only. Sourced by service.sh and action.sh.

fgp_locale() {
	_fgp_locale=$(getprop persist.sys.locale 2>/dev/null)
	[ -n "$_fgp_locale" ] || _fgp_locale=$(getprop ro.product.locale 2>/dev/null)
	case "$_fgp_locale" in
		zh|zh-*|zh_*) FGP_LANG=zh ;;
		*) FGP_LANG=en ;;
	esac
	export FGP_LANG
}

fgp_text() {
	if [ "$FGP_LANG" = zh ]; then printf '%s\n' "$1"; else printf '%s\n' "$2"; fi
}

fgp_active() {
	[ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ]
}

# Match the daemon's trusted directories. Never execute a relative PATH result.
fgp_find_bin() {
	_fgp_name=$1
	shift
	_fgp_path=$(command -v "$_fgp_name" 2>/dev/null) || _fgp_path=
	for _fgp_bin in "$_fgp_path" "$@"; do
		[ "${_fgp_bin##*/}" = "$_fgp_name" ] || continue
		case "${_fgp_bin%/*}" in
			/data/adb|/data/adb/ksu/bin|/data/adb/ksun/bin|/data/adb/ap/bin|/data/adb/apatch/bin|/system/bin|/system/xbin|/system_ext/bin|/vendor/bin|/product/bin) ;;
			*) continue ;;
		esac
		[ -f "$_fgp_bin" ] && [ -x "$_fgp_bin" ] || continue
		FGP_MANAGER_BIN=$_fgp_bin
		return 0
	done
	return 1
}

# Read-only: Action can identify the manager without testing an override.
fgp_detect_manager() {
	FGP_MANAGER_BIN=
	FGP_MANAGER=
	if [ -n "$KSU_MODULE" ] || [ -n "$KSU_VER" ]; then
		FGP_MANAGER=ksu
	elif [ -n "$AP_MODULE" ] || [ -n "$APATCH_VER" ]; then
		FGP_MANAGER=apatch
	elif [ -n "$MAGISK_VER" ]; then
		FGP_MANAGER=magisk
	fi
	case "$FGP_MANAGER" in
		ksu|'')
			if fgp_find_bin ksud /data/adb/ksud /data/adb/ksu/bin/ksud /data/adb/ksun/bin/ksud; then
				FGP_MANAGER=ksu
				return 0
			fi ;;
	esac
	case "$FGP_MANAGER" in
		apatch|'')
			if fgp_find_bin apd /data/adb/apd /data/adb/ap/bin/apd /data/adb/apatch/bin/apd; then
				FGP_MANAGER=apatch
				return 0
			fi ;;
	esac
	if [ -z "$FGP_MANAGER" ] && command -v magisk >/dev/null 2>&1; then FGP_MANAGER=magisk; fi
}

# Read the metadata without sourcing it. Accept old CRLF archives and a
# missing final newline. The backup contains only the version and description.
fgp_read_prop() {
	prop="$MODDIR/module.prop"
	backup="$MODDIR/.fgp-description"
	[ -f "$prop" ] && [ ! -L "$prop" ] || return 1
	cr=$(printf '\r')
	id=0
	descs=0
	code=
	while IFS= read -r line || [ -n "$line" ]; do
		line=${line%"$cr"}
		case "$line" in
			id=fgetpriority-next) id=$((id + 1)) ;;
			id=*) return 1 ;;
			versionCode=*) code=${line#versionCode=} ;;
			description=*) descs=$((descs + 1)); desc=${line#description=} ;;
		esac
	done < "$prop" || return 1
	[ "$id" = 1 ] && [ "$descs" = 1 ]
}

fgp_save_description() (
	MODDIR=$1
	fgp_read_prop || exit 1
	[ ! -L "$backup" ] && [ ! -d "$backup" ] || exit 1
	tmp=$(mktemp "$MODDIR/.fgp-description.XXXXXX") || exit 1
	trap 'rm -f "$tmp"' EXIT
	printf '%s\n%s\n' "$code" "$desc" > "$tmp" && mv -f "$tmp" "$backup"
)

# Always modify the current file, including on restore. Never replace the
# version, update URL or other properties with data from the backup.
fgp_write_prop() (
	fgp_read_prop || exit 1
	new_desc=$1
	if [ "$1" = --restore ]; then
		[ -f "$backup" ] && [ ! -L "$backup" ] || exit 0
		{ IFS= read -r saved_code && IFS= read -r new_desc; } < "$backup" || exit 1
		[ "$saved_code" = "$code" ] || exit 0
		# Leave descriptions edited by the user alone.
		case "$desc" in '['*' · '*'] '*) ;; *) exit 0 ;; esac
	else
		fgp_active || exit 1
		# Covers an in-place upgrade that skipped customize.sh.
		if [ ! -e "$backup" ]; then fgp_save_description "$MODDIR" || exit 1; fi
	fi
	[ -n "$new_desc" ] || exit 1
	case "$new_desc" in *"
"*|*"$cr"*) exit 1 ;; esac
	[ "$desc" != "$new_desc" ] || exit 0
	tmp=$(mktemp "$MODDIR/.module.prop.XXXXXX") || exit 1
	trap 'rm -f "$tmp"' EXIT
	while IFS= read -r line || [ -n "$line" ]; do
		line=${line%"$cr"}
		case "$line" in description=*) line="description=$new_desc" ;; esac
		printf '%s\n' "$line" || exit 1
	done < "$prop" > "$tmp" || exit 1
	[ "$1" = --restore ] || fgp_active || exit 1
	chmod 0644 "$tmp" && mv -f "$tmp" "$prop"
)

fgp_publish() {
	fgp_active || return 0
	case "$FGP_DISPLAY" in
		ksu|apatch) [ -n "$FGP_MANAGER_BIN" ] || return 1 ;;
		prop) fgp_write_prop "$1"; return $? ;;
		*) return 1 ;;
	esac
	timeout 2 "$FGP_MANAGER_BIN" module config set --temp override.description "$1"
}

fgp_start_display() {
	fgp_locale
	fgp_detect_manager
	FGP_DISPLAY=prop
	# Some launchers omit the module context. Only infer it in our own
	# installed directory and let the first write verify CLI support.
	if [ "$MODDIR" = /data/adb/modules/fgetpriority-next ] && [ -z "$KSU_MODULE$AP_MODULE" ]; then
		case "$FGP_MANAGER" in
			ksu) export KSU_MODULE=fgetpriority-next ;;
			apatch) export AP_MODULE=fgetpriority-next ;;
		esac
	fi
	if [ -n "$FGP_MANAGER_BIN" ]; then
		case "$FGP_MANAGER:$KSU_MODULE:$AP_MODULE" in
			ksu:fgetpriority-next:|apatch::fgetpriority-next) FGP_DISPLAY=$FGP_MANAGER ;;
		esac
	fi
	export FGP_DISPLAY FGP_MANAGER_BIN
	_fgp_start=$(fgp_text '[⏳内核 · ⏳同步] 正在启动' '[⏳Kernel · ⏳Sync] Starting')
	# Probe once with the first real update, then use the same backend for
	# the entire session. A native override would mask a later file fallback.
	if [ "$FGP_DISPLAY" != prop ] && fgp_publish "$_fgp_start" 2>/dev/null; then
		# A previous boot may have used the file fallback.
		if [ -f "$MODDIR/.fgp-description" ]; then fgp_write_prop --restore || :; fi
		return 0
	fi
	FGP_DISPLAY=prop
	fgp_publish "$_fgp_start"
}

# The daemon only invokes this helper on the legacy file backend.
case "$0" in
	*/status.sh)
		MODDIR=${0%/*}
		[ "$#" = 1 ] && fgp_write_prop "$1"
		exit $?
		;;
esac
