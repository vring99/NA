#!/system/bin/sh
# Load the authenticated detached CPU directory backend only for configurations that request sysfs records.
MODDIR=${0%/*}
[ ! -f "$MODDIR/disable" ] && [ ! -f "$MODDIR/remove" ] || exit 0
[ "${KSU:-}" = true ] && [ "$(uname -m)" = aarch64 ] && [ "$(id -u)" = 0 ] || exit 0
umask 077
NP_STATE=/data/nativeprofile-state
[ -d "$NP_STATE" ] && [ ! -L "$NP_STATE" ] || exit 0
[ ! -L "$NP_STATE/logs" ] && [ ! -L "$NP_STATE/logs/cpu-directory.log" ] || exit 0
mkdir -p "$NP_STATE/logs" && chmod 0700 "$NP_STATE/logs" || exit 0
exec > "$NP_STATE/logs/cpu-directory.log" 2>&1
"$MODDIR/bin/nativeprofile-boot-arm64" --verify-program || { echo cpu_directory_integrity_failed; exit 0; }
. "$MODDIR/kernel-modules.sh" || exit 0
. "$MODDIR/identity.sh" || exit 0
np_load_install_names || { echo cpu_directory_mapping_invalid; exit 0; }
np_load_backend_plan || exit 0
[ "$NP_NEED_CPU_DIRECTORY" = 1 ] || { echo cpu_directory_skipped; exit 0; }
[ -n "$NP_MODULE_CPU_DIRECTORY" ] && [ -n "$NP_DEVICE_CPU_DIRECTORY" ] || { echo cpu_directory_mapping_missing; exit 0; }
if [ "${NP_DIAG_DEFER:-0}" != 1 ]; then
  np_diagnostics_begin
  trap 'np_diagnostics_finish' EXIT
fi
cd "$MODDIR" || exit 0
if [ -d "/sys/module/$NP_MODULE_CPU_DIRECTORY" ]; then
  [ "$(cat "/sys/module/$NP_MODULE_CPU_DIRECTORY/parameters/device_name" 2>/dev/null)" = "$NP_DEVICE_CPU_DIRECTORY" ] &&
    [ -r "/sys/class/misc/$NP_DEVICE_CPU_DIRECTORY/dev" ] || {
      echo cpu_directory_registration_invalid
      np_diagnostics_failure cpu-directory registration_invalid
      exit 0
    }
  echo cpu_directory_present
  exit 0
fi
np_load_backend ko na_cpu_directory_model || { echo cpu_directory_load_failed; exit 0; }
[ -r "/sys/class/misc/$NP_DEVICE_CPU_DIRECTORY/dev" ] || {
  echo cpu_directory_registration_missing
  np_diagnostics_failure cpu-directory registration_missing
  exit 0
}
echo "cpu_directory_loaded=$NP_LOADED_KEY"
