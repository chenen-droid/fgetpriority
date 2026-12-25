#!/system/bin/sh
PATH=/data/adb/ksu/bin:$PATH
MODDIR=${0%/*}
KO="$MODDIR/ko/fgetpriority.ko"
SYNC="$MODDIR/bin/fgp-sync"
BOOT_ID="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)"
MARKER="$MODDIR/.loaded_boot"

if pkill -15 -x fgp-sync 2>/dev/null; then
	# Let the daemon exit and release its lock before forcing it.
	sleep 1
	pkill -9 -x fgp-sync 2>/dev/null
fi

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
	kptr_set=$(cat /proc/sys/kernel/kptr_restrict)
	echo 1 > /proc/sys/kernel/kptr_restrict
	addr=$(grep " kallsyms_lookup_name$" /proc/kallsyms | awk {'print "0x"$1'})
	echo $kptr_set > /proc/sys/kernel/kptr_restrict

	if ! insmod "$KO" kallsyms_lookup_name_fn="$addr" ; then
		ksud insmod "$KO" kallsyms_lookup_name_fn="$addr" || exit 1
	fi
	[ -n "$BOOT_ID" ] && printf '%s\n' "$BOOT_ID" > "$MARKER"
fi

if [ -x "$SYNC" ]; then
	"$SYNC" --daemon >/dev/null 2>&1 &
fi
