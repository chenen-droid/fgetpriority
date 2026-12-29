#!/system/bin/sh
PATH=/data/adb/ksu/bin:$PATH
MODDIR=${0%/*}
KO="$MODDIR/ko/fgetpriority.ko"
SYNC="$MODDIR/bin/fgp-sync"
BOOT_ID="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)"
MARKER="$MODDIR/.loaded_boot"

fgp_kernel_alive() {
	[ -x "$SYNC" ] || return 1
	"$SYNC" --status-brief 2>/dev/null | grep -q '^kernel_available=1$'
}

. "$MODDIR/status.sh"
fgp_active || exit 0

if pkill -15 -x fgp-sync 2>/dev/null; then
	# Let the daemon exit and release its lock before forcing it.
	sleep 1
	pkill -9 -x fgp-sync 2>/dev/null
fi

fgp_start_display || echo "fgetpriority: cannot publish startup status" >&2

LOADED=0
if lsmod | grep -q fgetpriority; then
	LOADED=1
elif [ -n "$BOOT_ID" ] && [ "$(cat "$MARKER" 2>/dev/null)" = "$BOOT_ID" ]; then
	# The module removes itself from the kernel module list after init, so
	# lsmod cannot see it. Remember within this boot that it is already
	# loaded to avoid loading a second copy if this script runs again.
	LOADED=1
fi

if [ "$LOADED" = 1 ]; then
	# Never unload a live module: patched syscalls may still branch into
	# module code while it is being freed. A module update takes effect
	# after the next reboot.
	echo "fgetpriority already loaded; reboot to load the updated module" >&2
else
	if [ ! -f "$KO" ]; then
		fgp_publish "$(fgp_text '[❌内核 · ⏸️同步] 缺少匹配的内核模块' '[❌Kernel · ⏸️Sync] No matching kernel module')"
		exit 1
	fi
	kptr_set=$(cat /proc/sys/kernel/kptr_restrict)
	echo 1 > /proc/sys/kernel/kptr_restrict
	addr=$(grep " kallsyms_lookup_name$" /proc/kallsyms | awk {'print "0x"$1'})
	echo $kptr_set > /proc/sys/kernel/kptr_restrict

	if ! insmod "$KO" kallsyms_lookup_name_fn="$addr" ; then
		if ! ksud insmod "$KO" kallsyms_lookup_name_fn="$addr"; then
			# The module hides itself from lsmod, and updating the module
			# directory removes $MARKER, so another load in the same boot
			# fails with EEXIST. Probe the live netlink family before
			# reporting a load failure.
			if fgp_kernel_alive; then
				echo "fgetpriority already loaded; reboot to load the updated module" >&2
			else
				fgp_publish "$(fgp_text '[❌内核 · ⏸️同步] 内核模块加载失败' '[❌Kernel · ⏸️Sync] Kernel module failed to load')"
				exit 1
			fi
		fi
	fi
	[ -n "$BOOT_ID" ] && printf '%s\n' "$BOOT_ID" > "$MARKER"
fi

if [ ! -x "$SYNC" ]; then
	fgp_publish "$(fgp_text '[⚠️内核 · ❌同步] fgp-sync 缺失或无法执行' '[⚠️Kernel · ❌Sync] Missing or non-executable fgp-sync')"
	exit 1
fi
"$SYNC" --daemon >/dev/null 2>&1 &
sync_pid=$!
# Catch early exec/linker failures without a resident supervisor.
sleep 1
if ! kill -0 "$sync_pid" 2>/dev/null && ! wait "$sync_pid"; then
	fgp_publish "$(fgp_text '[⚠️内核 · ❌同步] 同步服务启动失败' '[⚠️Kernel · ❌Sync] Failed to start sync service')"
	exit 1
fi
