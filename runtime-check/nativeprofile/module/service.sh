#!/system/bin/sh
MODDIR=${0%/*}
[ ! -f "$MODDIR/disable" ] && [ ! -f "$MODDIR/remove" ] || exit 0
# Retry a failed early framework-cache preparation after Android runtime services become available.
if [ -f "$MODDIR/framework-compat.sh" ]; then
  sh "$MODDIR/framework-compat.sh" "$MODDIR" boot >/dev/null 2>&1 &
fi
# Sync OMK and RS from the SO-decrypted local configuration during boot.
# The disable transition marks the module first, then restores OMK and removes NA's RS rules.
"$MODDIR/omk-sync.sh" --boot >/dev/null 2>&1 &
# Start the local SO configuration service; no network authorization runs at boot.
case "$(uname -m)" in
  aarch64) BOOT="$MODDIR/bin/nativeprofile-boot-arm64" ;;
  armv7l|armv8l) BOOT="$MODDIR/bin/nativeprofile-boot-armv7" ;;
  *) exit 1 ;;
esac
"$BOOT" >/dev/null 2>&1 &
# PackageManager owns independent optional callbacks; retry at this normal service boundary.
(sh "$MODDIR/gpu-redaction.sh" --install "$MODDIR" &&
 sh "$MODDIR/gpu-redaction.sh" --prune) >/dev/null 2>&1 &
# One bounded reaper retires redirect rules whose owner process exited. It never chooses a
# target app, never widens credentials, and stops while the module is disabled or removed.
case "$(uname -m)" in
  aarch64) NP_STATUS="$MODDIR/bin/nativeprofile-status-arm64" ;;
  armv7l|armv8l) NP_STATUS="$MODDIR/bin/nativeprofile-status-armv7" ;;
  *) NP_STATUS= ;;
esac
[ -n "$NP_STATUS" ] && "$NP_STATUS" --rule-reaper >/dev/null 2>&1 &
# The signed version record survives the main installer removing module.prop.
grep -qx 'buildType=debug' "$MODDIR/.version" || exit 0
umask 077
NP_LOGDIR=/data/nativeprofile-state/logs
mkdir -p "$NP_LOGDIR" || exit 1
chmod 0700 "$NP_LOGDIR" || exit 1
# Android logcat rotates at 512 KiB, retaining three previous files (about 2 MiB total).
exec logcat -b all -v epoch -f "$NP_LOGDIR/nativeprofile.log" -r 512 -n 3 -s NATIVEPROFILE:V NATIVEPROFILE_DIAG:V
