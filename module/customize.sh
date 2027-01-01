#!/system/bin/sh
# shellcheck disable=SC2034  # read by the module installer
SKIPUNZIP=0

# This file is adapted from the uidfake project

# Module updates require a reboot: never hot-run service.sh after install.
export MODULE_HOT_INSTALL_REQUEST="false"
unset MODULE_HOT_RUN_SCRIPT

ui_print "- Installing the LKM driver"

# 6.1.138-android14-11-g0c3559bcd85-ab14529892 -> android14-6.1
# The branch and the kernel version are two different things: the "11" in "android14-11" is a KMI
# generation, not a kernel version, and a 5.15 kernel from the android14 branches reports
# "android14-...". It is the branch that decides between two KMIs sharing a kernel version
# (android13-5.15 and android14-5.15), so both parts are read here.
kmi_from_uname() {
  _r="$(uname -r)"
  _branch="$(echo "$_r" | grep -oE 'android[0-9]+' | head -n1)"
  _ver="$(echo "$_r" | grep -oE '^[0-9]+\.[0-9]+' | head -n1)"

  if [ -n "$_branch" ]; then
    # The device names its branch, so only that branch's module will do: one from another branch
    # has a different vermagic and the kernel would refuse it anyway.
    echo "${_branch}-${_ver}"
  fi
}

KMI="$(kmi_from_uname)"
if [ -z "$KMI" ]; then
  # Vendor kernels may omit the android branch from uname (e.g. 5.10.233-gki-...).
  # Ask KernelSU first: it falls back to vendor module vermagic and can tell the
  # two 5.10 KMIs (android12-5.10 vs android13-5.10) apart.
  _ksud="$(command -v ksud 2>/dev/null || true)"
  if [ -z "$_ksud" ] && [ -x /data/adb/ksu/bin/ksud ]; then
    _ksud=/data/adb/ksu/bin/ksud
  fi
  if [ -n "$_ksud" ]; then
    _kmi="$("$_ksud" boot-info current-kmi 2>/dev/null || true)"
    _kmi="${_kmi%%-kg*}"
    case "$_kmi" in
      android[0-9]*-[0-9]*.[0-9]*) KMI="$_kmi" ;;
    esac
  fi
fi
_multi_cands=""
if [ -z "$KMI" ]; then
  # Last resort: match the kernel version alone. If several KMIs share this
  # version, do not guess: keep the closest build as .ko.try for manual choice.
  _ver="$(uname -r | grep -oE '^[0-9]+\.[0-9]+' | head -n1)"
  _cands=""
  for _c in $(ls "$MODPATH/ko" 2>/dev/null | sed 's/_arm64_fgetpriority\.ko$//' | sort -u); do
    [ "${_c#*-}" = "$_ver" ] && _cands="$_cands $_c"
  done
  _cands="${_cands# }"
  case "$_cands" in
    '') ;;
    *' '*) _multi_cands="$_cands" ;;
    *) KMI="$_cands" ;;
  esac
fi

SRC=""
[ -n "$KMI" ] && [ -f "$MODPATH/ko/${KMI}_arm64_fgetpriority.ko" ] && SRC="$MODPATH/ko/${KMI}_arm64_fgetpriority.ko"

if [ -n "$SRC" ]; then
  _fgp_src_name="$(basename "$SRC")"
  cp -f "$SRC" "$MODPATH/ko/fgetpriority.ko"
  for f in "$MODPATH"/ko/*_arm64_fgetpriority.ko; do
    [ -e "$f" ] && rm -f "$f"
  done
  ui_print "- $(uname -r) -> $_fgp_src_name"
else
  # Nothing here can load: the kernel refuses another KMI's vermagic, and the structures this
  # module reads differ between them. Keep the closest build for anyone who wants to try it.
  _want_ver="$(uname -r | grep -oE '^[0-9]+\.[0-9]+' | head -n1)"
  for _f in "$MODPATH"/ko/*-"$_want_ver"_arm64_fgetpriority.ko; do
    [ -e "$_f" ] || continue
    cp -f "$_f" "$MODPATH/ko/fgetpriority.ko.try"
    break
  done
  if [ -n "$_multi_cands" ]; then
    ui_print "! $(uname -r) matches multiple KMI builds: $_multi_cands"
    ui_print "! KernelSU did not report a definite KMI, so no KMI was chosen automatically."
    ui_print "! Confirm the right build and rename the copy manually (see docs/build.md):"
    ui_print "!   su -c 'mv $MODPATH/ko/fgetpriority.ko.try $MODPATH/ko/fgetpriority.ko && reboot'"
    ui_print "! ko/ has: $(ls "$MODPATH/ko" | tr '\n' ' ')"
  else
    ui_print "! No ko for $(uname -r) (KMI ${KMI:-unknown}). ko/ has: $(ls "$MODPATH/ko" | tr '\n' ' ')"
    ui_print "! A build for another KMI will not load, and forcing it in can crash or bootloop the"
    ui_print "! device. Build your own (docs/build.md) and report the device, its KMI and uname -r."
    ui_print "! To try the closest build anyway, unsupported and at your own risk:"
    ui_print "!   su -c 'mv $MODPATH/ko/fgetpriority.ko.try $MODPATH/ko/fgetpriority.ko && reboot'"
  fi
fi

# Record what was installed so service.sh/Action can verify the ko later and
# report the exact failure reason instead of a generic "load failed".
_fgp_prop_ver="$(sed -n 's/^version=//p' "$MODPATH/module.prop" 2>/dev/null | head -n1 | tr -d '\r')"
_fgp_prop_code="$(sed -n 's/^versionCode=//p' "$MODPATH/module.prop" 2>/dev/null | head -n1 | tr -d '\r')"
_fgp_ko_sha=""
if [ -f "$MODPATH/ko/fgetpriority.ko" ] && command -v sha256sum >/dev/null 2>&1; then
  _fgp_ko_sha="$(sha256sum "$MODPATH/ko/fgetpriority.ko" 2>/dev/null | awk '{print $1}')"
fi
{
  printf 'version=%s\n' "$_fgp_prop_ver"
  printf 'versionCode=%s\n' "$_fgp_prop_code"
  printf 'kmi=%s\n' "${KMI:-unknown}"
  printf 'source=%s\n' "${_fgp_src_name:-}"
  printf 'sha256=%s\n' "$_fgp_ko_sha"
} > "$MODPATH/.fgp-ko-info"

if [ -f "$MODPATH/status.sh" ]; then
  . "$MODPATH/status.sh"
  fgp_save_description "$MODPATH" || ui_print "! Unable to save the default module description"
fi

set_perm_recursive "$MODPATH" 0 0 0755 0644
for f in "$MODPATH"/*.sh; do chmod 0755 "$f"; done
[ -f "$MODPATH/ko/fgetpriority.ko" ] && chmod 0644 "$MODPATH/ko/fgetpriority.ko"
[ -f "$MODPATH/bin/fgp-sync" ] && chmod 0755 "$MODPATH/bin/fgp-sync"
