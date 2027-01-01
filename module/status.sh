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

# ---- boot/load diagnostics (only run from service.sh and Action) ----

fgp_boot_id() {
	cat /proc/sys/kernel/random/boot_id 2>/dev/null
}

fgp_info_get() {
	_fgp_info_key=$1
	[ -f "$MODDIR/.fgp-ko-info" ] || return 1
	sed -n "s/^${_fgp_info_key}=//p" "$MODDIR/.fgp-ko-info" 2>/dev/null | head -n 1 | tr -d '\r'
}

# 0 = present and matching .fgp-ko-info, 1 = missing, 2 = checksum mismatch
fgp_ko_check() {
	[ -f "$MODDIR/ko/fgetpriority.ko" ] || return 1
	_fgp_ko_want=$(fgp_info_get sha256)
	if [ -n "$_fgp_ko_want" ] && command -v sha256sum >/dev/null 2>&1; then
		_fgp_ko_got=$(sha256sum "$MODDIR/ko/fgetpriority.ko" 2>/dev/null | awk '{print $1}')
		[ "$_fgp_ko_got" = "$_fgp_ko_want" ] || return 2
	fi
	return 0
}

fgp_old_fget_found() {
	for _fgp_d in /data/adb/modules/fgetpriority /data/adb/modules_update/fgetpriority; do
		[ -d "$_fgp_d" ] || continue
		if [ -e "$_fgp_d/disable" ] || [ -e "$_fgp_d/remove" ]; then
			continue
		fi
		return 0
	done
	for _fgp_base in /data/adb/modules /data/adb/modules_update; do
		[ -d "$_fgp_base" ] || continue
		for _fgp_d in "$_fgp_base"/*; do
			[ -d "$_fgp_d" ] || continue
			if [ -e "$_fgp_d/disable" ] || [ -e "$_fgp_d/remove" ]; then
				continue
			fi
			[ -f "$_fgp_d/module.prop" ] || continue
			_fgp_id=$(sed -n 's/^id=//p' "$_fgp_d/module.prop" 2>/dev/null | tr -d '\r' | head -n 1)
			[ "$_fgp_id" = fgetpriority ] && return 0
		done
	done
	# Our module hides itself from /proc/modules; a visible entry is the old one.
	grep -q '^fgetpriority ' /proc/modules 2>/dev/null && return 0
	return 1
}

fgp_tosya_found() {
	for _fgp_d in /data/adb/tosya*; do
		[ -e "$_fgp_d" ] && return 0
	done
	for _fgp_base in /data/adb/modules /data/adb/modules_update; do
		[ -d "$_fgp_base" ] || continue
		for _fgp_d in "$_fgp_base"/*; do
			[ -d "$_fgp_d" ] || continue
			if [ -e "$_fgp_d/disable" ] || [ -e "$_fgp_d/remove" ]; then
				continue
			fi
			case "${_fgp_d##*/}" in tosya|hma-uidfake) return 0 ;; esac
			_fgp_id=$(sed -n 's/^id=//p' "$_fgp_d/module.prop" 2>/dev/null | tr -d '\r' | head -n 1)
			[ "$_fgp_id" = tosya ] && return 0
			for _fgp_f in "$_fgp_d/tosya.ko" "$_fgp_d/ko/tosya.ko" "$_fgp_d/bin/tosya-sync"; do
				[ -e "$_fgp_f" ] && return 0
			done
		done
	done
	[ -e /data/adb/service.d/.tosyacleanup.sh ] && return 0
	grep -q '^tosya ' /proc/modules 2>/dev/null && return 0
	return 1
}

fgp_load_error_current() {
	[ -f "$MODDIR/.fgp-load-error" ] || return 1
	_fgp_err_boot=$(sed -n 's/^boot_id=//p' "$MODDIR/.fgp-load-error" 2>/dev/null | head -n 1 | tr -d '\r')
	[ -n "$_fgp_err_boot" ] && [ "$_fgp_err_boot" = "$(fgp_boot_id)" ]
}

fgp_load_error_key() {
	[ -f "$MODDIR/.fgp-load-error" ] || return 1
	_fgp_err_txt=$(cat "$MODDIR/.fgp-load-error" 2>/dev/null)
	case "$_fgp_err_txt" in
		*"Key was rejected"*|*EKEYREJECTED*|*"Required key not available"*|*"PKCS#7 signature not signed"*|*"unsigned module"*|*"Loading of unsigned"*|*"os error 126)"*|*"os error 129)"*)
			printf '%s\n' signature ;;
		*"File exists"*|*EEXIST*|*"os error 17)"*|*"visible in lsmod"*|*"old same-name module"*)
			if fgp_old_fget_found; then
				printf '%s\n' old_fget
			else
				printf '%s\n' old_next
			fi ;;
		*"Device or resource busy"*|*EBUSY*|*"os error 16)"*)
			if fgp_tosya_found; then
				printf '%s\n' tosya
			else
				printf '%s\n' busy
			fi ;;
		*"Exec format error"*|*"Invalid module format"*|*"version magic"*|*"Unknown symbol"*|*"no symbol version"*|*"disagrees about version"*|*"os error 8)"*)
			printf '%s\n' abi_mismatch ;;
		*"Operation not permitted"*|*"Permission denied"*|*"os error 1)"*|*"os error 13)"*)
			printf '%s\n' permission ;;
		*)
			printf '%s\n' load_failed ;;
	esac
}

fgp_write_load_error() {
	_fgp_stage=$1
	_fgp_rc=$2
	_fgp_msg=$3
	{
		printf 'boot_id=%s\n' "$(fgp_boot_id)"
		printf 'stage=%s\nrc=%s\nat=%s\n' "$_fgp_stage" "$_fgp_rc" "$(date +%s 2>/dev/null)"
		printf '%s\n' '--- error ---'
		printf '%s\n' "$_fgp_msg"
	} > "$MODDIR/.fgp-load-error" 2>/dev/null
}

fgp_clear_load_error() {
	rm -f "$MODDIR/.fgp-load-error" 2>/dev/null
}

fgp_boot_marker_matches() {
	[ -f "$MODDIR/.loaded_boot" ] || return 1
	[ "$(tr -d '\r' < "$MODDIR/.loaded_boot" 2>/dev/null)" = "$(fgp_boot_id)" ]
}

fgp_diag_card() {
	_fgp_dkey=$1
	case "$_fgp_dkey" in
		disabled) _zh='模块已禁用或待删除'; _en='Module disabled or marked for removal' ;;
		no_ko) _zh='缺少匹配的内核模块'; _en='No matching kernel module' ;;
		ko_mismatch) _zh='内核模块文件不完整或校验失败，请重新安装'; _en='Kernel module missing or checksum mismatch; reinstall' ;;
		signature) _zh='内核拒绝未签名模块（模块签名校验开启）'; _en='Kernel rejected unsigned module (signature enforcement)' ;;
		old_fget) _zh='检测到原版 fgetpriority 残留，卸载并完整重启'; _en='Old fgetpriority found; uninstall and full reboot' ;;
		old_next) _zh='内核里已有旧版模块，需要完整重启'; _en='Old kernel module still loaded; full reboot required' ;;
		tosya) _zh='检测到 Tosya 冲突，卸载后完整重启'; _en='Tosya conflict; uninstall it and full reboot' ;;
		busy) _zh='内核模块被占用，加载失败（若装过内核内置 Tosya/SuSFS 集成版，也可能是 Tosya 冲突）'; _en='Kernel module busy; load failed (could also be a Tosya conflict with a kernel-built-in Tosya/SuSFS integration)' ;;
		abi_mismatch) _zh='内核模块与当前内核不匹配（装错包或需重新编译）'; _en='Kernel module does not match this kernel' ;;
		permission) _zh='没有加载内核模块的权限'; _en='No permission to load kernel module' ;;
		load_failed) _zh='内核模块加载失败（点执行查看详情）'; _en='Kernel module failed to load (see Action)' ;;
		sync_missing) _zh='fgp-sync 缺失或无法执行'; _en='fgp-sync missing or not executable' ;;
		sync_failed) _zh='内核正常，同步服务启动失败（点执行查看详情）'; _en='Kernel ok, sync service failed to start (see Action)' ;;
		not_run) _zh='模块脚本本次开机未运行（临时 root / late-load 常见）'; _en='Module scripts not run this boot (temp root/late-load)' ;;
		kernel_old) _zh='内核模块为旧版，需要完整重启'; _en='Kernel module is old; full reboot required' ;;
		kernel_mismatch) _zh='内核模块版本与模块不一致，需要完整重启'; _en='Kernel module version mismatch; full reboot required' ;;
		ok) _zh='未发现异常'; _en='No problems found' ;;
		*) _zh='内核模块加载失败'; _en='Kernel module failed to load' ;;
	esac
	if [ "$FGP_LANG" = zh ]; then printf '%s\n' "$_zh"; else printf '%s\n' "$_en"; fi
}

fgp_diag_advice() {
	case "$1" in
		disabled)
			fgp_text '模块目录里有 disable 或 remove 标记，删掉后重启。' 'Remove disable/remove from the module directory and reboot.' ;;
		no_ko|ko_mismatch)
			fgp_text '重新下载并刷入完整的模块 zip，确认安装时选中了当前内核 KMI 对应的 ko。' 'Reinstall the full module zip and make sure the ko for this kernel KMI was selected.' ;;
		signature)
			fgp_text '内核开启了模块签名强制校验（CONFIG_MODULE_SIG_FORCE），未签名的第三方 ko 会被拒绝。' 'The kernel enforces module signature verification (CONFIG_MODULE_SIG_FORCE); unsigned third-party modules are rejected.'
			fgp_text '这不是模块文件的问题；需要支持加载未签名模块的 root/内核（KernelSU/APatch 内核补丁、关闭 sig_enforce），当前临时 root 环境加载不了。' 'This is not a module file problem. Use a root/kernel that allows unsigned modules (KernelSU/APatch kernel patched, sig_enforce cleared); this temporary-root environment cannot load it.' ;;
		old_fget)
			fgp_text '卸载原版 fgetpriority（id=fgetpriority），确认 /data/adb/modules/fgetpriority 已删除，然后完整重启。' 'Uninstall the original fgetpriority (id=fgetpriority), remove /data/adb/modules/fgetpriority, then do a full reboot.' ;;
		old_next)
			fgp_text '内核里还加载着旧版 fgetpriority，完整重启（不要软重启）后才会换成当前 ko。' 'An old fgetpriority module is still loaded in the kernel; do a full reboot (not a soft reboot) to load the current ko.' ;;
		tosya)
			fgp_text '先卸载 Tosya 及其内核模块，完整重启后再用 fgetpriority。' 'Uninstall Tosya and its kernel module, do a full reboot, then install fgetpriority.' ;;
		busy)
			fgp_text '内核模块被占用；完整重启后重试，仍有同名模块时先清理残留。若装过内核内置 Tosya/SuSFS 集成版，也可能是 Tosya 冲突。' 'The kernel module name is busy; do a full reboot and retry, cleaning up leftovers if needed. If a kernel-built-in Tosya/SuSFS integration is installed, it may also be a Tosya conflict.' ;;
		abi_mismatch)
			fgp_text 'ko 与当前内核不匹配（KMI/vermagic/符号不一致）；确认装的是对应当前内核的包，或按 docs/build.md 重新编译。' 'The ko does not match this kernel (KMI/vermagic/symbols). Install the package for this kernel or rebuild per docs/build.md.' ;;
		permission)
			fgp_text '加载内核模块需要完整的 root 权限；临时 root/late-load 需要允许加载内核模块。' 'Loading a kernel module needs full root; a temporary root/late-load environment must allow kernel module loading.' ;;
		sync_missing)
			fgp_text '模块里的 bin/fgp-sync 缺失或没有执行权限，重新刷入完整 zip。' 'bin/fgp-sync is missing or not executable; reinstall the full zip.' ;;
		sync_failed|load_failed)
			fgp_text '看上面的错误信息；也可以在 root shell 里手动执行 sh /data/adb/modules/fgetpriority-next/service.sh 再试一次。' 'Check the error above; you can also run sh /data/adb/modules/fgetpriority-next/service.sh from a root shell and retry.' ;;
		not_run)
			fgp_text '常见于临时 root/late-load：模块脚本本次开机还没执行。拿到 root 后执行 sh /data/adb/modules/fgetpriority-next/service.sh，或重新触发 late-load 的模块脚本。' 'Common with temporary root/late-load: module scripts have not run this boot. After getting root, run sh /data/adb/modules/fgetpriority-next/service.sh or re-trigger late-load module scripts.' ;;
		kernel_old|kernel_mismatch)
			fgp_text '完整重启一次即可加载磁盘上的新 ko；软重启不会更换内核模块。' 'Do a full reboot to load the new ko from disk; a soft reboot does not replace a loaded kernel module.' ;;
	esac
}

fgp_publish_kernel_error() {
	_fgp_perr_reason=$(fgp_diag_card "$1")
	if [ "$FGP_LANG" = zh ]; then
		fgp_publish "[❌内核 · ⏸️同步] $_fgp_perr_reason"
	else
		fgp_publish "[❌Kernel · ⏸️Sync] $_fgp_perr_reason"
	fi
}

fgp_publish_sync_error() {
	_fgp_perr_reason=$(fgp_diag_card "$1")
	if [ "$FGP_LANG" = zh ]; then
		fgp_publish "[⚠️内核 · ❌同步] $_fgp_perr_reason"
	else
		fgp_publish "[⚠️Kernel · ❌Sync] $_fgp_perr_reason"
	fi
}

# Explicit helper entry points for the legacy file backend. Sourced callers
# never hit this block and never exit.
case "${0##*/}" in
	status.sh)
		case "$0" in
			*/*) MODDIR=${0%/*} ;;
			*) MODDIR=. ;;
		esac
		case "${1:-}" in
			--write-prop)
				[ "$#" = 2 ] || exit 2
				fgp_write_prop "$2"
				exit $?
				;;
			--restore-prop)
				[ "$#" = 1 ] || exit 2
				fgp_write_prop --restore
				exit $?
				;;
			*)
				exit 2
				;;
		esac
		;;
esac
