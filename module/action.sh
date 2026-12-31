#!/system/bin/sh
# Read-only diagnostics. Do not start the daemon or change the pause marker.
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
daemon= pid= paused= kernel= gen= count= apps= pairs= updated= action= message= reason= zwc_mode= zwc_layout= kernel_version=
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
		last_apps) apps=$value ;;
		last_pairs) pairs=$value ;;
		last_update_unix) updated=$value ;;
		last_action) action=$value ;;
		last_message) message=$value ;;
		last_clear_reason) reason=$value ;;
	esac
done <<EOF
$result
EOF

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

if fgp_load_error_current; then
	printf '\n'
	fgp_text '【最近一次加载错误】' '[Last load error]'
	sed -n '/^--- error ---$/,$p' "$MODDIR/.fgp-load-error" 2>/dev/null | tail -n 20
fi
if [ -s "$MODDIR/.fgp-sync.log" ] && { [ "$daemon" != 1 ] || [ "$diag" != ok ]; }; then
	printf '\n'
	fgp_text '【同步服务日志】' '[Sync service log]'
	tail -n 10 "$MODDIR/.fgp-sync.log" 2>/dev/null
fi
