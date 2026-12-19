#!/system/bin/sh
# Start only the required NA backends; existing external SUSFS is never loaded or modified here.
MODDIR=${0%/*}
[ ! -f "$MODDIR/disable" ] && [ ! -f "$MODDIR/remove" ] || exit 0
[ "${KSU:-}" = true ] && [ "$(uname -m)" = aarch64 ] && [ "$(id -u)" = 0 ] || exit 0

umask 077
NP_STATE=/data/nativeprofile-state
[ -d "$NP_STATE" ] && [ ! -L "$NP_STATE" ] || exit 0
[ ! -L "$NP_STATE/logs" ] && [ ! -L "$NP_STATE/logs/susfs-lkm.log" ] || exit 0
mkdir -p "$NP_STATE/logs" && chmod 0700 "$NP_STATE/logs" || exit 0
exec > "$NP_STATE/logs/susfs-lkm.log" 2>&1

# Check the signed checksum list before executing any optional backend binary.
"$MODDIR/bin/nativeprofile-boot-arm64" --verify-program || { echo integrity_failed; exit 0; }
. "$MODDIR/kernel-modules.sh" || exit 0
. "$MODDIR/identity.sh" || exit 0
np_load_install_names || { echo installation_mapping_invalid; exit 0; }
np_load_backend_plan || exit 0
np_diagnostics_begin
trap 'np_diagnostics_finish' EXIT
NP_DIAG_DEFER=1 sh "$MODDIR/file-view.sh"
NP_DIAG_DEFER=1 sh "$MODDIR/cpu-directory.sh"

# This optional read-only verifier accelerates fresh namespace ownership checks; all failures keep the userspace path.
np_namespace_verifier() (
  [ "$NP_NEED_FILE_VIEW" = 1 ] || { echo namespace_verifier_skipped; return 0; }
  cd "$MODDIR" || return 1
  # The normal file-view transaction already checks exact identity and namespace exclusivity at commit.
  # Keep the separate verifier only for the directory fallback when that backend is unavailable.
  # misc_register completes in the kernel before Android's uevent worker creates /dev/na_file_view.
  if [ -d /sys/module/$NP_MODULE_FILE_VIEW ] && [ -r /sys/class/misc/$NP_DEVICE_FILE_VIEW/dev ]; then
    echo namespace_verifier_reused_file_view
    return 0
  fi
  [ -d /sys/module/$NP_MODULE_NAMESPACE ] && { echo namespace_verifier_present; return 0; }
  np_load_backend ko na_namespace_verifier || { echo namespace_verifier_userspace_fallback; return 0; }
  echo "namespace_verifier_loaded=na_namespace_verifier-$NP_LOADED_KEY.ko"
)
np_namespace_verifier

# Load the in-tree CPU snapshot provider after program verification.
# Its artifact is checked against a list the signed manifest authenticates, and only the exact KMI is accepted.
# Check the ephemeral control through Root-only kernel metadata, never a stale userspace path cache.
np_cpu_provider_ready() (
  NP_CONTROL_NAME=$(cat /sys/module/$NP_MODULE_CPU/parameters/control_name 2>/dev/null) || return 1
  case "$NP_CONTROL_NAME" in ''|*[!0-9a-f]*) return 1 ;; esac
  if "$NP_ID_STATUS" --cpu-content-view >/dev/null 2>&1; then
    [ "$(cat /sys/module/$NP_MODULE_CPU/parameters/managed_lifetime 2>/dev/null)" = Y ] || return 1
  fi
  [ "$NP_CONTROL_NAME" = "$NP_CPU_CONTROL" ] && [ -f "/proc/$NP_CONTROL_NAME" ]
)

# Repair stale kernel export length through the existing NA permission, then require a real policy read.
np_cpu_policy_export_ready() (
  dd if=/sys/fs/selinux/policy of=/dev/null bs=4096 count=1 2>/dev/null && return 0
  echo cpu_policy_export_unavailable
  NP_KSUD=/data/adb/ksud
  [ -x "$NP_KSUD" ] && [ ! -L "$NP_KSUD" ] || return 1
  # KernelSU clones the current policy before applying this rule already declared in sepolicy.rule.
  # Re-serialization repairs stale length bookkeeping without replacing live rules with a base policy.
  "$NP_KSUD" sepolicy patch 'allow nativeprofile_mount proc file write' || return 1
  # Some ksud versions return zero even when the kernel rejects a patch; never trust that exit alone.
  dd if=/sys/fs/selinux/policy of=/dev/null bs=4096 count=1 2>/dev/null || return 1
  echo cpu_policy_export_recovered
)

# Label only this installation prefix while preserving the live Android network restrictions.
np_cpu_provider_policy() (
  NP_RULE="genfscon proc /${NP_CPU_DATA_PREFIX}_ u:object_r:proc_meminfo:s0"
  NP_POLICY="$MODDIR/bin/magiskpolicy-arm64"
  NP_GUARD="$MODDIR/bin/na-policy-guard-arm64"
  [ -x "$NP_POLICY" ] && [ ! -L "$NP_POLICY" ] || return 1
  [ -x "$NP_GUARD" ] && [ ! -L "$NP_GUARD" ] || return 1
  np_cpu_policy_export_ready || return 1
  # Both helpers are signed. Refuse unknown live flags rather than reloading an incomplete export.
  "$NP_GUARD" --apply "$NP_POLICY" "$NP_CPU_DATA_PREFIX" || return 1
  # The tool may log a rejected statement and still return zero; require the actual live rule too.
  # Stream large vendor policies: Android's external printf cannot accept the entire dump as one argument.
  # The completion marker also rejects a matching line followed by a failed policy reader, without pipefail.
  { "$NP_POLICY" --print-rules && printf '%s\n' '__NP_POLICY_READ_COMPLETE__'; } |
    awk -v expected="$NP_RULE" '$0 == expected { found++ }
      $0 == "__NP_POLICY_READ_COMPLETE__" { complete++ }
      END { exit found != 1 || complete != 1 }'
)

# Preserve a live provider; prepare its installation label before loading any new data publisher.
np_cpu_provider() (
  cd "$MODDIR" || return 1
  if "$NP_ID_STATUS" --cpu-content-view; then
    echo cpu_provider_original_inode_view
  else
    np_cpu_provider_policy || {
      echo cpu_provider_policy_failed
      np_diagnostics_failure cpu-provider installation_label_unavailable
      return 1
    }
  fi
  if [ -d /sys/module/$NP_MODULE_CPU ]; then
    np_cpu_provider_ready || { echo cpu_provider_not_ready; np_diagnostics_failure cpu-provider control_not_ready; return 1; }
    echo cpu_provider_present
    return 0
  fi
  np_load_backend ko na_cpu_provider || { echo cpu_provider_load_failed; return 1; }
  np_cpu_provider_ready || { echo cpu_provider_not_ready; np_diagnostics_failure cpu-provider control_not_ready; return 1; }
  echo "cpu_provider_loaded=$NP_LOADED_KEY"
)
if [ "$NP_NEED_CPU" = 1 ]; then
  np_cpu_provider
else
  echo cpu_provider_skipped
fi
# The compatibility client may use a backend already supplied by the device.
echo susfs_integration=external_only
exit 0
