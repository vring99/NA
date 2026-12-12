#!/system/bin/sh
# Retire only this installation's managed leases; encrypted user configuration keeps its existing lifecycle.
MODDIR=${0%/*}
# Retire only authenticated legacy containers; mapped images are deferred safely.
sh "$MODDIR/retire-gpu.sh" --uninstall "$MODDIR" || echo legacy_gpu_cleanup_deferred
# Live independent callbacks retain their genuine package until the last reader exits.
sh "$MODDIR/gpu-redaction.sh" --uninstall "$MODDIR" || echo gpu_redaction_cleanup_deferred
# Remove only the version block owned by NA, without needing its config service during uninstall.
sh "$MODDIR/omk-sync.sh" --clear-rs || echo rs_version_cleanup_unavailable
case "$(uname -m)" in
  aarch64) NP_STATUS="$MODDIR/bin/nativeprofile-status-arm64" ;;
  armv7l|armv8l) NP_STATUS="$MODDIR/bin/nativeprofile-status-armv7" ;;
  *) exit 0 ;;
esac
if [ -x "$NP_STATUS" ]; then
  "$NP_STATUS" --install-clear || echo installation_scope_cleanup_unavailable
fi
exit 0
