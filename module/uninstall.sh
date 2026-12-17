#!/system/bin/sh
PATH=/data/adb/ksu/bin:$PATH

pkill -9 -x fgp-sync 2>/dev/null

if [ "$KSU_LATE_LOAD" = "1" ]; then
	(lsmod | grep -q fgetpriority && rmmod fgetpriority ) > /dev/null 2>1 &
fi

# EOF
