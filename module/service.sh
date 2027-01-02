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

# Print a single validated non-zero kallsyms address, or nothing.
# Runs in a subshell so helper variables never leak into the loader logic.
fgp_kallsyms_addr() (
	_addr=$(grep " kallsyms_lookup_name$" /proc/kallsyms 2>/dev/null | head -n 1 | awk '{print "0x"$1}')
	case "$_addr" in
		0x*)
			_hex=${_addr#0x}
			case "$_hex" in
				''|*[!0-9a-fA-F]*) return 0 ;;
			esac
			case "$_hex" in
				*[1-9a-fA-F]*) printf '%s\n' "$_addr" ;;
			esac ;;
	esac
)

. "$MODDIR/status.sh"
fgp_active || exit 0

if pkill -15 -x fgp-sync 2>/dev/null; then
	# Let the daemon exit and release its lock before forcing it.
	sleep 1
	pkill -9 -x fgp-sync 2>/dev/null
fi

fgp_start_display || echo "fgetpriority: cannot publish startup status" >&2

if [ ! -x "$SYNC" ]; then
	fgp_write_load_error "sync" "missing" "missing or non-executable $SYNC"
	fgp_publish_sync_error sync_missing
	exit 1
fi

LOADED=0
if lsmod | grep -q '^fgetpriority '; then
	# Our module hides itself from lsmod; a visible entry is another
	# fgetpriority (usually the original module) that occupies the name.
	if ! fgp_kernel_alive; then
		fgp_write_load_error "lsmod" "exists" "kernel module 'fgetpriority' is already loaded (visible in lsmod) but the fgp netlink family is unavailable"
		fgp_publish_kernel_error old_fget
		echo "fgetpriority: old same-name module is loaded; remove it and reboot" >&2
		exit 1
	fi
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
	if fgp_kernel_alive; then
		fgp_clear_load_error
	fi
	echo "fgetpriority already loaded; reboot to load the updated module" >&2
else
	if [ ! -f "$KO" ]; then
		fgp_write_load_error "ko" "missing" "missing $KO"
		fgp_publish_kernel_error no_ko
		exit 1
	fi
	fgp_ko_check
	_fgp_ko_rc=$?
	if [ "$_fgp_ko_rc" -ne 0 ]; then
		fgp_write_load_error "ko" "$_fgp_ko_rc" "ko checksum does not match .fgp-ko-info: $KO"
		fgp_publish_kernel_error ko_mismatch
		exit 1
	fi
	kptr_set=$(cat /proc/sys/kernel/kptr_restrict 2>/dev/null)
	case "$kptr_set" in
		0|1|2) ;;
		*) kptr_set= ;;
	esac
	echo 1 > /proc/sys/kernel/kptr_restrict
	addr=$(fgp_kallsyms_addr)
	[ -n "$kptr_set" ] && echo "$kptr_set" > /proc/sys/kernel/kptr_restrict

	if [ -n "$addr" ]; then
		ins_out=$(insmod "$KO" kallsyms_lookup_name_fn="$addr" 2>&1)
	else
		ins_out=$(insmod "$KO" 2>&1)
	fi
	ins_rc=$?
	ks_out=
	ks_rc=0
	# The module removes itself from /proc/modules at the end of a clean init,
	# so a visible entry after insmod means init did not complete.
	_visible_residual=0
	if grep -q '^fgetpriority ' /proc/modules 2>/dev/null; then
		_visible_residual=1
	fi
	# A signal exit (e.g. an Oops killed insmod mid-init) or a module still
	# registered after insmod means module init did not complete cleanly.
	# Retrying via ksud would run init again on top of a half-loaded module
	# and can repeat a crash; report the failure instead.
	_unsafe_fail=0
	if [ "$_visible_residual" = 1 ] || { [ "$ins_rc" -ne 0 ] && [ "$ins_rc" -gt 128 ]; }; then
		_unsafe_fail=1
	fi
	if [ "$_unsafe_fail" = 1 ]; then
		fgp_write_load_error "load" "$ins_rc" "insmod rc=$ins_rc (not retried: signal exit or module still registered): $ins_out
ksud insmod skipped to avoid repeating a failed module init"
		_fgp_key=$(fgp_load_error_key)
		[ -n "$_fgp_key" ] || _fgp_key=load_failed
		fgp_publish_kernel_error "$_fgp_key"
		echo "fgetpriority: kernel module load failed: $ins_out" >&2
		exit 1
	elif [ "$ins_rc" -ne 0 ]; then
		if command -v ksud >/dev/null 2>&1; then
			if [ -n "$addr" ]; then
				ks_out=$(ksud insmod "$KO" kallsyms_lookup_name_fn="$addr" 2>&1)
			else
				ks_out=$(ksud insmod "$KO" 2>&1)
			fi
			ks_rc=$?
		else
			ks_out="ksud not found"
			ks_rc=127
		fi
		if [ "$ks_rc" -ne 0 ]; then
			fgp_write_load_error "load" "$ins_rc" "insmod rc=$ins_rc: $ins_out
ksud insmod rc=$ks_rc: $ks_out"
			# The module hides itself from lsmod, and updating the module
			# directory removes $MARKER, so another load in the same boot
			# fails with EEXIST. Probe the live netlink family before
			# reporting a load failure.
			if fgp_kernel_alive; then
				fgp_clear_load_error
			else
				_fgp_key=$(fgp_load_error_key)
				[ -n "$_fgp_key" ] || _fgp_key=load_failed
				fgp_publish_kernel_error "$_fgp_key"
				echo "fgetpriority: kernel module load failed: $ins_out" >&2
				exit 1
			fi
		fi
	fi
	if ! fgp_kernel_alive; then
		fgp_write_load_error "load" "$ins_rc" "insmod rc=$ins_rc: $ins_out
ksud insmod rc=$ks_rc: $ks_out
kernel netlink state unavailable after load"
		fgp_publish_kernel_error load_failed
		exit 1
	fi
	fgp_clear_load_error
	[ -n "$BOOT_ID" ] && printf '%s\n' "$BOOT_ID" > "$MARKER"
fi

LOG="$MODDIR/.fgp-daemon.log"
if [ -f "$LOG" ]; then
	mv -f "$LOG" "$LOG.prev" 2>/dev/null || true
fi
( ulimit -f 1024 2>/dev/null || true; exec "$SYNC" --daemon ) >>"$LOG" 2>&1 &
sync_pid=$!
# Catch early exec/linker failures without a resident supervisor.
sleep 1
if ! kill -0 "$sync_pid" 2>/dev/null && ! wait "$sync_pid"; then
	fgp_write_load_error "daemon" "1" "fgp-sync exited immediately during startup"
	fgp_publish_sync_error sync_failed
	exit 1
fi
