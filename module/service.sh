#!/system/bin/sh
PATH=/data/adb/ksu/bin:$PATH
MODDIR=${0%/*}
KO="$MODDIR/ko/fgetpriority.ko"
SYNC="$MODDIR/bin/fgp-sync"

if pkill -15 -x fgp-sync 2>/dev/null; then
	# Let the daemon exit and release its lock before forcing it.
	sleep 1
	pkill -9 -x fgp-sync 2>/dev/null
fi

kptr_set=$(cat /proc/sys/kernel/kptr_restrict)
echo 1 > /proc/sys/kernel/kptr_restrict
addr=$(grep " kallsyms_lookup_name$" /proc/kallsyms | awk {'print "0x"$1'})
echo $kptr_set > /proc/sys/kernel/kptr_restrict

if lsmod | grep -q fgetpriority; then
	rmmod "$KO"
fi

if ! insmod "$KO" kallsyms_lookup_name_fn="$addr" ; then
	ksud insmod "$KO" kallsyms_lookup_name_fn="$addr" || exit 1
fi

if [ -x "$SYNC" ] && lsmod | grep -q fgetpriority; then
	"$SYNC" --daemon >/dev/null 2>&1 &
fi
