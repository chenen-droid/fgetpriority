#!/system/bin/sh
PATH=/data/adb/ksu/bin:$PATH

if pkill -15 -x fgp-sync 2>/dev/null; then
	sleep 1
	pkill -9 -x fgp-sync 2>/dev/null
fi

# Do not unload the kernel module at runtime: in-flight syscalls may still
# reference module code that rmmod would free. Removal completes on reboot.

MODDIR=${0%/*}
rm -f "$MODDIR/.arm_attempt" "$MODDIR/.fgp-daemon.log" "$MODDIR/.fgp-daemon.log.prev" 2>/dev/null || true
if [ -f "$MODDIR/status.sh" ] && [ -f "$MODDIR/.fgp-description" ]; then
	. "$MODDIR/status.sh"
	fgp_write_prop --restore || :
fi

# EOF
