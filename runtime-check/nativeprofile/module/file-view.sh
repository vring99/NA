#!/system/bin/sh
# Load a signed same-family file view; the kernel verifies the accepted ABI.
MODDIR=${0%/*}
[ ! -f "$MODDIR/disable" ] && [ ! -f "$MODDIR/remove" ] || exit 0
[ "${KSU:-}" = true ] && [ "$(uname -m)" = aarch64 ] && [ "$(id -u)" = 0 ] || exit 0
umask 077
NP_STATE=/data/nativeprofile-state
[ -d "$NP_STATE" ] && [ ! -L "$NP_STATE" ] || exit 0
[ ! -L "$NP_STATE/logs" ] && [ ! -L "$NP_STATE/logs/file-view.log" ] || exit 0
mkdir -p "$NP_STATE/logs" && chmod 0700 "$NP_STATE/logs" || exit 0
exec > "$NP_STATE/logs/file-view.log" 2>&1
"$MODDIR/bin/nativeprofile-boot-arm64" --verify-program || { echo file_view_integrity_failed; exit 0; }
. "$MODDIR/kernel-modules.sh" || exit 0
. "$MODDIR/identity.sh" || exit 0
np_load_install_names || { echo file_view_mapping_invalid; exit 0; }
np_load_backend_plan || exit 0
[ "$NP_NEED_FILE_VIEW" = 1 ] || { echo file_view_skipped; exit 0; }
if [ "${NP_DIAG_DEFER:-0}" != 1 ]; then
  np_diagnostics_begin
  trap 'np_diagnostics_finish' EXIT
fi
cd "$MODDIR" || exit 0
[ -d /sys/module/$NP_MODULE_FILE_VIEW ] && { echo file_view_present; exit 0; }
np_load_backend ko na_file_view || { echo file_view_load_failed; exit 0; }
[ -r /sys/class/misc/$NP_DEVICE_FILE_VIEW/dev ] || { echo file_view_registration_missing; np_diagnostics_failure file-view registration_missing; exit 0; }
[ -c /dev/$NP_DEVICE_FILE_VIEW ] || echo file_view_device_node_pending
echo "file_view_loaded=$NP_LOADED_KEY"
