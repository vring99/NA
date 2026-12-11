#!/system/bin/sh
# Retire only this installation's managed leases; encrypted user configuration keeps its existing lifecycle.
MODDIR=${0%/*}
# Retire only authenticated legacy containers; mapped images are deferred safely.
sh "$MODDIR/retire-gpu.sh" --uninstall "$MODDIR" || echo legacy_gpu_cleanup_deferred
# Live independent callbacks retain their genuine package until the last reader exits.
sh "$MODDIR/gpu-redaction.sh" --uninstall "$MODDIR" || echo gpu_redaction_cleanup_deferred
# Remove only the version block owned by NA, without needing its config service during uninstall.
sh "$MODDIR/omk-sync.sh" --clear-rs || echo rs_version_cleanup_unavailable
# Remove only this component's public agent code; installed credentials remain in their existing lifecycle.
NP_FRAMEWORK_PUBLIC=/data/nativeprofile-framework
if [ -d "$NP_FRAMEWORK_PUBLIC" ] && [ ! -L "$NP_FRAMEWORK_PUBLIC" ] && [ "$(stat -c %u "$NP_FRAMEWORK_PUBLIC")" = 0 ]; then
  for NP_FRAMEWORK_AGENT in "$NP_FRAMEWORK_PUBLIC"/agent-arm64-*.so "$NP_FRAMEWORK_PUBLIC"/agent-armv7-*.so; do
    [ -f "$NP_FRAMEWORK_AGENT" ] && [ ! -L "$NP_FRAMEWORK_AGENT" ] || continue
    [ "$(stat -c %u "$NP_FRAMEWORK_AGENT")" = 0 ] || continue
    rm -f "$NP_FRAMEWORK_AGENT"
  done
  rmdir "$NP_FRAMEWORK_PUBLIC" 2>/dev/null || true
fi
case "$(uname -m)" in
  aarch64) NP_STATUS="$MODDIR/bin/nativeprofile-status-arm64" ;;
  armv7l|armv8l) NP_STATUS="$MODDIR/bin/nativeprofile-status-armv7" ;;
  *) exit 0 ;;
esac
if [ -x "$NP_STATUS" ]; then
  "$NP_STATUS" --install-clear || echo installation_scope_cleanup_unavailable
fi
exit 0
