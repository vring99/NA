#!/system/bin/sh
# Optional SUSFS backend belongs to this Na module and is selected anew on every boot.
MODDIR=${0%/*}
[ ! -f "$MODDIR/disable" ] && [ ! -f "$MODDIR/remove" ] || exit 0
# Validate device-local framework definitions before target application forks; optional CPU setup remains independent.
if [ "$(id -u)" = 0 ] && [ -f "$MODDIR/framework-compat.sh" ]; then
  sh "$MODDIR/framework-compat.sh" "$MODDIR" boot >/dev/null 2>&1 || true
fi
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
NP_LKM="$MODDIR"

# SUSFS serves only the CPU compatibility transport; never load or alter it for properties or GPU alone.
[ "$NP_NEED_CPU" = 1 ] || { echo susfs_skipped_cpu_disabled_or_unused; exit 0; }
"$NP_ID_STATUS" --cpu-content-view && { echo susfs_skipped_original_inode_view; exit 0; }

# A loaded installation backend is identified through its authenticated ioctl, including ioctl-only builds.
if [ -d "/sys/module/$NP_MODULE_SUSFS" ] && "$NP_ID_STATUS" --install-control; then
  echo existing_installation_susfs
  exit 0
fi

# Verify exactly one fixed relative artifact from the program-signed SHA256 list.
np_lkm_verify() (
  cd "$MODDIR" || exit 1
  NP_RECORD=$(awk -v name="$1" '$2 == name { print; count++ } END { if (count != 1) exit 1 }' ko/SHA256SUMS) || exit 1
  printf '%s\n' "$NP_RECORD" | sha256sum -c - >/dev/null 2>&1
)

np_lkm_verify bin/susfs_probe || { echo integrity_failed; np_diagnostics_failure susfs probe_hash_failed; exit 0; }
"$NP_LKM/bin/susfs_probe"
NP_RESULT=$?
case "$NP_RESULT" in
  0) echo existing_susfs; exit 0 ;;
  10) ;;
  *) echo "probe_inconclusive=$NP_RESULT"; np_diagnostics_failure susfs "probe_exit=$NP_RESULT"; exit 0 ;;
esac

# Use the same kernel-series selection as installation and the CPU/file-view backends.
NP_KERNEL=$(cat /proc/sys/kernel/osrelease) || { echo kernel_unavailable; np_diagnostics_failure susfs kernel_unavailable; exit 0; }
NP_INFO=$(np_kernel_kmi) || { echo kernel_unavailable; np_diagnostics_failure susfs kernel_unavailable; exit 0; }
NP_KMI=${NP_INFO%% *}
[ -n "$NP_KMI" ] || { echo "unsupported_kmi=$NP_KERNEL"; np_diagnostics_failure susfs unsupported_kmi; exit 0; }
NP_KO="ko/susfs_guard_lkm-$NP_KMI.ko"
# Prefer a shipped generation-specific image; the upstream loader's generic failure code is not an ABI retry signal.
for NP_CANDIDATE in $(np_backend_candidates "$MODDIR/ko" susfs_guard_lkm "$NP_KMI" "${NP_INFO#* }"); do
  NP_KO=${NP_CANDIDATE#"$MODDIR/"}
  break
done
np_lkm_verify bin/susfs_insmod && np_lkm_verify "$NP_KO" || { echo integrity_failed; np_diagnostics_failure susfs artifact_hash_failed; exit 0; }
echo "selected_kmi=$NP_KMI"
"$NP_LKM/bin/susfs_insmod" --module-name "$NP_MODULE_SUSFS" "$MODDIR/$NP_KO" "control_name=$NP_DEVICE_SUSFS"
NP_RESULT=$?
[ "$NP_RESULT" = 0 ] || { echo "load_failed=$NP_RESULT"; np_diagnostics_failure susfs "load_exit=$NP_RESULT"; exit 0; }
# Require the public SUSFS query ABI as well as the installation control used by CPU workers.
"$NP_LKM/bin/susfs_probe" || { echo post_load_probe_failed; np_diagnostics_failure susfs post_load_probe_failed; exit 0; }
# Android creates misc nodes asynchronously; require a bounded management receipt.
NP_CTL_TRIES=0
while ! "$NP_ID_STATUS" --install-control; do
  NP_CTL_TRIES=$((NP_CTL_TRIES + 1))
  [ "$NP_CTL_TRIES" -lt 20 ] || {
    echo scoped_control_unavailable
    np_diagnostics_failure susfs scoped_control_unavailable
    exit 0
  }
  sleep 0.1
done
echo loaded
exit 0
