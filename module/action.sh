#!/system/bin/sh
# Diagnostics, plus a one-shot Oplus debug_package cleanup on Oplus devices.
# Do not start the daemon or change the pause marker.
MODDIR=${0%/*}
. "$MODDIR/status.sh"
fgp_locale
fgp_detect_manager

cr=$(printf '\r')
while IFS= read -r line || [ -n "$line" ]; do
	line=${line%"$cr"}
	case "$line" in version=*) version=${line#version=}; break ;; esac
done < "$MODDIR/module.prop"
mod_code=$(sed -n 's/^versionCode=//p' "$MODDIR/module.prop" 2>/dev/null | tr -d '\r' | head -n 1)
printf 'fgetpriority-next  %s\n\n' "$version"
case "$FGP_MANAGER" in
	ksu) printf 'KernelSU %s\n' "$KSU_VER" ;;
	apatch) printf 'APatch %s\n' "$APATCH_VER" ;;
	magisk) printf 'Magisk %s\n' "$MAGISK_VER" ;;
esac
release=$(uname -r)
printf 'Linux %s' "${release%%-*}"
case "$release" in
	*-android[0-9]*)
		branch=${release#*-android}
		minor=${release#*.}
		printf '  ·  KMI android%s-%s.%s' "${branch%%-*}" "${release%%.*}" "${minor%%.*}" ;;
esac
printf '\n'

status_ok=1
result=
if [ ! -x "$MODDIR/bin/fgp-sync" ]; then
	status_ok=0
elif ! result=$("$MODDIR/bin/fgp-sync" --status-brief 2>/dev/null); then
	status_ok=0
	result=
fi

# These fields are data, never shell statements.
daemon='' pid='' paused='' kernel='' gen='' count='' apps='' pairs='' updated='' action='' message='' reason='' zwc_mode='' zwc_layout='' kernel_version='' kernel_armed=''
parse_brief() {
	daemon='' pid='' paused='' kernel='' gen='' count='' apps='' pairs='' updated='' action='' message='' reason='' zwc_mode='' zwc_layout='' kernel_version='' kernel_armed=''
	while IFS='=' read -r key value; do
		case "$key" in
			daemon_running) daemon=$value ;;
			daemon_pid) pid=$value ;;
			paused) paused=$value ;;
			kernel_available) kernel=$value ;;
			kernel_generation) gen=$value ;;
			kernel_pairs) count=$value ;;
			zwc_mode) zwc_mode=$value ;;
			zwc_layout) zwc_layout=$value ;;
			kernel_version) kernel_version=$value ;;
			kernel_armed) kernel_armed=$value ;;
			last_apps) apps=$value ;;
			last_pairs) pairs=$value ;;
			last_update_unix) updated=$value ;;
			last_action) action=$value ;;
			last_message) message=$value ;;
			last_clear_reason) reason=$value ;;
		esac
	done <<EOF
$1
EOF
}
parse_brief "$result"

# Capture the circuit-breaker state before --arm may replace the marker with
# the current boot id.
arm_stale=0
arm_prev=
if [ -f "$MODDIR/.arm_attempt" ]; then
	arm_prev=$(tr -d '\r\n' < "$MODDIR/.arm_attempt" 2>/dev/null)
fi
if [ -n "$arm_prev" ]; then
	boot_now=$(fgp_boot_id | tr -d '\r\n')
	if [ "$arm_prev" != "$boot_now" ]; then
		arm_stale=1
	fi
fi

if [ "$kernel" = 1 ] && [ "$kernel_armed" = 0 ] && [ -x "$MODDIR/bin/fgp-sync" ]; then
	printf '\n'
	fgp_text '内核 hook 未启用，正在尝试手动启用…' 'Kernel hooks inactive; trying manual arm...'
	arm_out=$("$MODDIR/bin/fgp-sync" --arm 2>&1)
	arm_rc=$?
	if [ -n "$arm_out" ]; then
		printf '%s\n' "$arm_out"
	fi
	if [ "$arm_rc" -eq 0 ]; then
		if result=$("$MODDIR/bin/fgp-sync" --status-brief 2>/dev/null); then
			parse_brief "$result"
		fi
	fi
fi

printf '\n'
fgp_text '【当前状态】' '[Current status]'
if [ "$status_ok" != 1 ]; then
	fgp_text '⚠️ 无法读取 fgp-sync 状态' '⚠️ Cannot read fgp-sync status'
fi
if [ "$daemon" = 1 ]; then
	fgp_text "✅ 同步服务运行中  PID $pid" "✅ Sync service running  PID $pid"
else
	fgp_text '❌ 同步服务未运行' '❌ Sync service not running'
fi
if [ "$paused" = 1 ]; then fgp_text '⏸️ 已手动暂停' '⏸️ Manually paused'; fi
if [ "$kernel" = 1 ]; then
	fgp_text '✅ 内核通信正常' '✅ Kernel reachable'
	if [ "$kernel_armed" = 0 ]; then
		fgp_text '⚠️ 内核 hook 未启用（运行时 ABI 未就绪）' '⚠️ Kernel hooks inactive (runtime ABI pending)'
	fi
	fgp_text "内核规则表  $count 对规则 · Generation $gen" "Kernel table  $count pairs · Generation $gen"
else
	fgp_text '⚠️ 无法查询内核状态' '⚠️ Kernel state unavailable'
fi
case "$zwc_mode" in
	raw)
		if [ "$zwc_layout" = 1 ]; then
			fgp_text '✅ 零宽  热补丁模式' '✅ Zero-width  Raw hook'
		else
			fgp_text '⚠️ 零宽  热补丁模式（布局未就绪，仅绝对路径）' '⚠️ Zero-width  Raw hook (layout missing, absolute paths only)'
		fi ;;
	kprobe)
		fgp_text '⚠️ 零宽  兼容模式（kprobe，路径查找开销较高）' '⚠️ Zero-width  Kprobe fallback (higher lookup cost)' ;;
	off)
		fgp_text '❌ 零宽  未启用' '❌ Zero-width  Disabled' ;;
	unknown)
		fgp_text '⚠️ 零宽  旧内核不支持或状态未知' '⚠️ Zero-width  Unsupported by kernel or unknown' ;;
esac

printf '\n'
fgp_text '【HMA-OSS 最近同步记录】' '[Last HMA-OSS sync event]'
if [ -n "$apps" ] && [ -n "$pairs" ]; then
	fgp_text "作用域 $apps 个应用 · $pairs 对规则" "Scoped apps  $apps · Rule pairs  $pairs"
fi
if [ -n "$updated" ] && [ "$updated" != 0 ]; then
	date -d "@$updated" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || printf '%s\n' "$updated"
fi
case "$action" in
	applied) fgp_text '同步成功' 'Rules applied' ;;
	unchanged) fgp_text '规则无变化' 'Rules unchanged' ;;
	cleared|latched)
		case "$reason" in
			empty) fgp_text '作用域为空，规则已清空' 'Empty scope, rules cleared' ;;
			missing) fgp_text '未找到配置，规则已清空' 'Config missing, rules cleared' ;;
			invalid) fgp_text '配置异常，规则已清空' 'Invalid config, rules cleared' ;;
			*) fgp_text '规则已清空' 'Rules cleared' ;;
		esac ;;
	paused) fgp_text '已暂停' 'Paused' ;;
	starting|resuming) fgp_text '正在启动同步' 'Starting sync' ;;
	error) printf '❌ %s\n' "$message" ;;
	*) fgp_text '暂无记录' 'No record' ;;
esac

printf '\n'
fgp_text '【诊断】' '[Diagnosis]'
fgp_ko_check
ko_rc=$?
ver_key=
if [ "$kernel" = 1 ]; then
	if [ -z "$kernel_version" ] || [ "$kernel_version" = unknown ]; then
		ver_key=kernel_old
		fgp_text "内核模块版本: 未知（旧版 ko，不返回版本号）；模块版本: ${mod_code:-未知}" "Kernel module version: unknown (old ko); package version: ${mod_code:-unknown}"
	else
		if [ -n "$mod_code" ] && [ "$kernel_version" != "$mod_code" ]; then
			ver_key=kernel_mismatch
		else
			ver_key=ok
		fi
		fgp_text "内核模块版本: $kernel_version；模块版本: ${mod_code:-未知}" "Kernel module version: $kernel_version; package version: ${mod_code:-unknown}"
	fi
fi

err_key=
if fgp_load_error_current; then
	err_key=$(fgp_load_error_key)
fi

diag=
if [ -e "$MODDIR/disable" ] || [ -e "$MODDIR/remove" ]; then
	diag=disabled
elif [ "$status_ok" != 1 ]; then
	if [ ! -x "$MODDIR/bin/fgp-sync" ]; then
		diag=sync_missing
	else
		diag=sync_failed
	fi
elif [ "$kernel" = 1 ]; then
	if [ "$ver_key" != ok ]; then
		diag=$ver_key
	elif [ "$daemon" != 1 ]; then
		if [ ! -x "$MODDIR/bin/fgp-sync" ]; then
			diag=sync_missing
		else
			diag=sync_failed
		fi
	else
		diag=ok
	fi
else
	if [ "$ko_rc" = 1 ]; then
		diag=no_ko
	elif [ "$ko_rc" = 2 ]; then
		diag=ko_mismatch
	elif [ -n "$err_key" ]; then
		diag=$err_key
	elif fgp_old_fget_found; then
		diag=old_fget
	elif fgp_boot_marker_matches; then
		diag=old_next
	else
		diag=not_run
	fi
fi

if [ "$diag" = ok ]; then
	fgp_text '✅ 未发现异常' '✅ No problems found'
else
	printf '⚠️ %s\n' "$(fgp_diag_card "$diag")"
	fgp_diag_advice "$diag"
fi

if [ "$arm_stale" = 1 ]; then
	fgp_text '⚠️ 上次启动时内核 hook 启用异常，已进入安全保护状态（自动启用暂停，设备未受影响）；点“执行”可重试启用。' '⚠️ Kernel hook arming failed last boot; automatic arming is paused for safety (device unaffected). Tap Action to retry.'
fi

if fgp_load_error_current; then
	printf '\n'
	fgp_text '【最近一次加载错误】' '[Last load error]'
	sed -n '/^--- error ---$/,$p' "$MODDIR/.fgp-load-error" 2>/dev/null | tail -n 20
fi

if [ -s "$MODDIR/.fgp-daemon.log" ]; then
	printf '\n'
	fgp_text '【后台同步日志】' '[Daemon log]'
	tail -n 15 "$MODDIR/.fgp-daemon.log"
fi

# Oplus (ColorOS) records packages installed via adb/pm in
# Settings.Secure.debug_package, which detectors compare against the visible
# package list.  Only touch it on Oplus devices and only from manual Action.
fgp_is_oplus() {
	case "$(getprop ro.build.version.oplusrom 2>/dev/null)$(getprop ro.build.version.opporom 2>/dev/null)" in
		?*) return 0 ;;
	esac
	case "$(getprop ro.product.brand 2>/dev/null) $(getprop ro.product.manufacturer 2>/dev/null)" in
		*OPPO*|*OnePlus*|*Oneplus*|*oneplus*|*realme*|*Realme*|*REALME*) return 0 ;;
	esac
	return 1
}

if fgp_is_oplus && command -v settings >/dev/null 2>&1; then
	debug_pkg=$(settings get secure debug_package 2>/dev/null | tr -d '\r')
	if [ -n "$debug_pkg" ] && [ "$debug_pkg" != null ]; then
		debug_bak="$MODDIR/.debug_package.bak"
		printf '\n'
		if [ ! -e "$debug_bak" ]; then
			if printf '%s\n' "$debug_pkg" > "$debug_bak" 2>/dev/null; then
				chmod 600 "$debug_bak" 2>/dev/null || :
				fgp_text "已备份 ColorOS 安装记录（debug_package）到 ${debug_bak##*/}" "Backed up ColorOS install record (debug_package) to ${debug_bak##*/}"
			else
				fgp_text '⚠️ 无法备份 ColorOS 安装记录，跳过清理' '⚠️ Cannot back up ColorOS install record; skipped cleanup'
				debug_bak=
			fi
		fi
		if [ -n "$debug_bak" ]; then
			settings delete secure debug_package >/dev/null 2>&1
			debug_new=$(settings get secure debug_package 2>/dev/null | tr -d '\r')
			if [ -z "$debug_new" ] || [ "$debug_new" = null ]; then
				fgp_text '🧹 已清理 ColorOS 安装记录（debug_package）' '🧹 Cleared ColorOS install record (debug_package)'
			else
				fgp_text '⚠️ ColorOS 安装记录清理失败' '⚠️ Failed to clear ColorOS install record'
			fi
		fi
	fi
fi
